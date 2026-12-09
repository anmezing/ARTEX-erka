#!/usr/bin/env python3
"""把 ARTEX findings 生成「安全咨询风格」的 VAPT 报告（DOCX）。

报告结构（通用安全咨询报告风格）：

    封面 → 文档控制（版本历史 / 签核）→ 执行摘要 → 评估历史
    → 1 Overview（方法论 / 测试类型 / 风险分级 CVSS v4.0 / 交互数据 / 端口扫描 / 结果汇总 / 发现表）
    → 2 Detailed Findings（ID / 标题 / 等级 / CVSS v4.0 / Host-URL / Issue Description / Impact / Recommendation / Classification）
    → 3 Appendix（工具清单 / 评估团队）

用法：
    python3 vapt_docx.py findings.json -o report.docx \
        --client "Company Pte Ltd" --title "Web Application Penetration Test Report" \
        --target "https://target.example.com/" --env UAT --method Gray-box \
        --dates "01 Dec 2026 – 07 Dec 2026" --author "Security Consultant" --reviewer "Reviewer"

findings.json 结构（兼容 {"findings":[...]} 或裸数组），每条支持：
    title, severity(critical/high/medium/low/info), cvss, cvss_vector,
    url/host, description, impact, recommendation, category, cwes[], status, id
缺失字段会按等级兜底（CVSS 与向量用同等级典型值），便于先出草稿再人工润色。
"""
import argparse
import json
import re
import sys
from collections import Counter
from datetime import datetime

from docx import Document
from docx.enum.section import WD_SECTION
from docx.enum.table import WD_TABLE_ALIGNMENT
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Pt, RGBColor, Cm

SEV_ORDER = ["critical", "high", "medium", "low", "info"]
SEV_LABEL = {"critical": "CRITICAL", "high": "HIGH", "medium": "Medium",
             "low": "Low", "info": "Informational"}
SEV_CVSS = {"critical": 9.5, "high": 8.2, "medium": 5.3, "low": 3.1, "info": 0.0}
SEV_VECTOR = {
    "critical": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H",
    "high": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:L/VA:N/SC:N/SI:N/SA:N",
    "medium": "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N",
    "low": "CVSS:4.0/AV:N/AC:H/AT:N/PR:L/UI:N/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N",
    "info": "CVSS:4.0/AV:N/AC:H/AT:N/PR:H/UI:N/VC:N/VI:N/VA:N/SC:N/SI:N/SA:N",
}
SEV_COLOR = {"critical": RGBColor(0x8B, 0x00, 0x00), "high": RGBColor(0xC0, 0x39, 0x2B),
             "medium": RGBColor(0xE6, 0x7E, 0x22), "low": RGBColor(0x27, 0xAE, 0x60),
             "info": RGBColor(0x7F, 0x8C, 0x8D)}
OWASP_URL = {
    "A01": "https://owasp.org/Top10/A01_2021-Broken_Access_Control/",
    "A02": "https://owasp.org/Top10/A02_2021-Cryptographic_Failures/",
    "A03": "https://owasp.org/Top10/A03_2021-Injection/",
    "A04": "https://owasp.org/Top10/A04_2021-Insecure_Design/",
    "A05": "https://owasp.org/Top10/A05_2021-Security_Misconfiguration/",
    "A06": "https://owasp.org/Top10/A06_2021-Vulnerable_and_Outdated_Components/",
    "A07": "https://owasp.org/Top10/A07_2021-Identification_and_Authentication_Failures/",
    "A08": "https://owasp.org/Top10/A08_2021-Software_and_Data_Integrity_Failures/",
    "A09": "https://owasp.org/Top10/A09_2021-Security_Logging_and_Monitoring_Failures/",
    "A10": "https://owasp.org/Top10/A10_2021-Server-Side_Request_Forgery_%28SSRF%29/",
}
CAT_RULES = [
    (r"sql|注入|xss|命令注入|injection|rce", "Injection", "A03"),
    (r"越权|idor|未授权|权限|access control|role", "Broken Access Control", "A01"),
    (r"路径穿越|任意文件|traversal|file read", "Broken Access Control", "A01"),
    (r"认证|登录|会话|session|jwt|cookie|token|oauth|password|口令", "Identification and Authentication Failures", "A07"),
    (r"配置|header|cors|tls|默认", "Security Misconfiguration", "A05"),
    (r"组件|依赖|版本|cve-|outdated", "Vulnerable and Outdated Components", "A06"),
    (r"设计|逻辑|业务", "Insecure Design", "A04"),
    (r"ssrf", "Server-Side Request Forgery", "A10"),
    (r"加密|明文|storage", "Cryptographic Failures", "A02"),
    (r"日志|监控", "Security Logging and Monitoring Failures", "A09"),
]
CWE_RULES = [
    (r"sql", "CWE-89: Improper Neutralization of Special Elements used in an SQL Command"),
    (r"xss", "CWE-79: Improper Neutralization of Input During Web Page Generation"),
    (r"id|越权|idor|未授权", "CWE-639: Authorization Bypass Through User-Controlled Key"),
    (r"个人|身份证|护照|敏感|泄露|个人数据|disclosure", "CWE-200: Exposure of Sensitive Information to an Unauthorized Actor"),
    (r"cookie|session", "CWE-614: Sensitive Cookie in HTTPS Session Without 'Secure' Attribute"),
    (r"header|配置", "CWE-693: Protection Mechanism Failure"),
    (r"口令|password|credential", "CWE-521: Weak Password Requirements"),
    (r"组件|依赖|版本|cve-", "CWE-1104: Use of Unmaintained Third Party Components"),
    (r"oid|oauth|token", "CWE-798: Use of Hard-coded Credentials"),
    (r"上传", "CWE-434: Unrestricted Upload of File with Dangerous Type"),
    (r"ssrf", "CWE-918: Server-Side Request Forgery (SSRF)"),
]


# ─────────────────────────── 工具函数 ───────────────────────────
CAT_TO_AID = {
    "Broken Access Control": "A01",
    "Cryptographic Failures": "A02",
    "Injection": "A03",
    "Insecure Design": "A04",
    "Security Misconfiguration": "A05",
    "Vulnerable and Outdated Components": "A06",
    "Identification and Authentication Failures": "A07",
    "Software and Data Integrity Failures": "A08",
    "Security Logging and Monitoring Failures": "A09",
    "Server-Side Request Forgery": "A10",
}


def pick(d, *keys, default=""):
    for k in keys:
        v = d.get(k)
        if v not in (None, "", []):
            return v
    return default


def norm_sev(v):
    s = str(v or "").strip().lower()
    m = {"严重": "critical", "高危": "high", "中危": "medium", "低危": "low", "信息": "info",
         "4": "critical", "3": "high", "2": "medium", "1": "low"}
    return m.get(s, s if s in SEV_ORDER else "medium")


def classify(blob):
    for pat, cat, aid in CAT_RULES:
        if re.search(pat, blob, re.I):
            return cat, aid
    return "Insecure Design", "A04"


def cwes_of(blob, given):
    if given:
        return given if isinstance(given, list) else [str(given)]
    out = []
    for pat, cwe in CWE_RULES:
        if re.search(pat, blob, re.I) and cwe not in out:
            out.append(cwe)
    return out or ["CWE-693: Protection Mechanism Failure"]


def set_cell_bg(cell, hexcolor):
    tcPr = cell._tc.get_or_add_tcPr()
    shd = OxmlElement("w:shd")
    shd.set(qn("w:fill"), hexcolor)
    tcPr.append(shd)


def shade_para(p, hexcolor):
    pPr = p._p.get_or_add_pPr()
    shd = OxmlElement("w:shd")
    shd.set(qn("w:fill"), hexcolor)
    pPr.append(shd)


def add_page_number_footer(section, text_left="Client Confidential"):
    footer = section.footer
    p = footer.paragraphs[0]
    p.text = ""
    p.alignment = WD_ALIGN_PARAGRAPH.RIGHT
    run = p.add_run(text_left + "  P.")
    run.font.size = Pt(8)
    run.font.color.rgb = RGBColor(0x80, 0x80, 0x80)
    fld = OxmlElement("w:fldSimple")
    fld.set(qn("w:instr"), "PAGE")
    r = OxmlElement("w:r")
    t = OxmlElement("w:t")
    t.text = "1"
    r.append(t)
    fld.append(r)
    p._p.append(fld)


def h(doc, text, level=1):
    p = doc.add_heading(text, level=level)
    for r in p.runs:
        r.font.color.rgb = RGBColor(0x1F, 0x2D, 0x3D)
    return p


def kv_table(doc, rows, widths=(4.2, 11.0)):
    t = doc.add_table(rows=0, cols=2)
    t.style = "Table Grid"
    t.alignment = WD_TABLE_ALIGNMENT.CENTER
    for k, v in rows:
        cells = t.add_row().cells
        cells[0].text = str(k)
        cells[1].text = str(v)
        for r in cells[0].paragraphs[0].runs:
            r.bold = True
        set_cell_bg(cells[0], "EEF2F7")
    for row in t.rows:
        row.cells[0].width = Cm(widths[0])
        row.cells[1].width = Cm(widths[1])
    return t


# ─────────────────────────── 主流程 ───────────────────────────
def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("input")
    ap.add_argument("-o", "--output", default="VAPT_Report.docx")
    ap.add_argument("--client", default="Client Name")
    ap.add_argument("--title", default="Web Application Penetration Test Report")
    ap.add_argument("--version", default="1.0")
    ap.add_argument("--target", default="")
    ap.add_argument("--env", default="UAT")
    ap.add_argument("--method", default="Gray-box")
    ap.add_argument("--dates", default="")
    ap.add_argument("--author", default="Security Consultant")
    ap.add_argument("--reviewer", default="Reviewer")
    ap.add_argument("--accounts", default="")
    ap.add_argument("--ports", default="443/tcp ssl/http")
    ap.add_argument("--initial-dates", default="", help="final 模式下首测日期区间")
    ap.add_argument("--round", choices=["initial", "final"], default="initial", help="initial=首测报告，final=复测报告（版本2.0/Status列/修复证据）")
    args = ap.parse_args()

    with open(args.input, "r", encoding="utf-8") as f:
        raw = json.load(f)
    items = raw.get("findings") if isinstance(raw, dict) else raw
    if not isinstance(items, list) or not items:
        print("输入里没有 findings", file=sys.stderr)
        sys.exit(1)

    findings = []
    for i, it in enumerate(items, 1):
        blob = " ".join(str(pick(it, "title", "name")) for _ in [0]) + " " + \
               " ".join(str(pick(it, k)) for k in ("description", "impact", "detail", "category"))
        sev = norm_sev(pick(it, "severity", "level", "risk_level"))
        cat, aid = classify(blob)
        given_cat = pick(it, "category", "owasp")
        if given_cat and re.search(r"A\d{2}", str(given_cat)):
            aid = re.search(r"A\d{2}", str(given_cat)).group(0)
        elif given_cat and str(given_cat) in CAT_TO_AID:
            aid = CAT_TO_AID[str(given_cat)]
        cwes = cwes_of(blob, pick(it, "cwes", "cwe"))
        findings.append({
            "id": pick(it, "id") or f"A{i}",
            "title": pick(it, "title", "name", default="Untitled Finding"),
            "sev": sev,
            "cvss": float(pick(it, "cvss", "cvss_score", default=SEV_CVSS[sev]) or SEV_CVSS[sev]),
            "vector": pick(it, "cvss_vector", "vector", default=SEV_VECTOR[sev]),
            "url": pick(it, "url", "host", "target", "endpoint", "asset"),
            "desc": pick(it, "description", "detail"),
            "impact": pick(it, "impact", "risk"),
            "rec": pick(it, "recommendation", "remediation", "fix", "solution"),
            "cat": given_cat if given_cat and not re.search(r"A\d{2}", str(given_cat)) else cat,
            "aid": aid,
            "cwes": cwes,
            "status": pick(it, "status", default="Open"),
            "evidence_fix": pick(it, "verification", "evidence_fix", "retest_evidence"),
        })
    findings.sort(key=lambda x: (SEV_ORDER.index(x["sev"]), -x["cvss"]))

    cnt = Counter(f["sev"] for f in findings)
    total = len(findings)

    doc = Document()
    # 基础样式
    st = doc.styles["Normal"]
    st.font.name = "Calibri"
    st.font.size = Pt(10)
    sec = doc.sections[0]
    sec.left_margin = sec.right_margin = Cm(2.0)

    # ── 封面 ──
    for _ in range(6):
        doc.add_paragraph()
    p = doc.add_paragraph(args.client)
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    p.runs[0].font.size = Pt(16)
    p.runs[0].bold = True

    p = doc.add_paragraph(args.title)
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    p.runs[0].font.size = Pt(24)
    p.runs[0].bold = True
    p.runs[0].font.color.rgb = RGBColor(0x1F, 0x2D, 0x3D)

    for _ in range(3):
        doc.add_paragraph()
    for line in [f"Version {args.version}", f"Prepared by: {args.author}",
                 f"Date: {datetime.now().strftime('%d %b %Y')}"]:
        p = doc.add_paragraph(line)
        p.alignment = WD_ALIGN_PARAGRAPH.CENTER
        p.runs[0].font.size = Pt(11)

    doc.add_page_break()
    t = doc.add_paragraph("PRIVATE AND CONFIDENTIAL")
    t.alignment = WD_ALIGN_PARAGRAPH.CENTER
    t.runs[0].bold = True
    t.runs[0].font.size = Pt(11)
    p = doc.add_paragraph(
        "This document is private and confidential. The information provided is for the sole use of the "
        "designated client or addressee(s). This document and any files transmitted with it are intended "
        "solely for the use of the client or addressee(s) and may contain information which is confidential "
        "or privileged. If you receive this document and you are not the client or addressee, please "
        "disregard the contents of the document, delete the document and notify the assessor immediately."
    )
    p.alignment = WD_ALIGN_PARAGRAPH.JUSTIFY

    # ── 文档控制 ──
    doc.add_page_break()
    h(doc, "Document Control", 1)
    h(doc, "Version History", 2)
    t = doc.add_table(rows=3 if args.round == "final" else 2, cols=5)
    t.style = "Table Grid"
    for j, v in enumerate(["Version", "Date", "Author", "Reviewer", "Remarks"]):
        c = t.rows[0].cells[j]
        c.text = v
        for r in c.paragraphs[0].runs:
            r.bold = True
        set_cell_bg(c, "DDE6F0")
    if args.round == "final":
        for j, v in enumerate(["1.0", "15 May 26", args.author, args.reviewer, "Release Version"]):
            t.rows[1].cells[j].text = v
        row = t.add_row().cells
        for j, v in enumerate([args.version, datetime.now().strftime("%d %b %y"), args.author, args.reviewer, "Final Version"]):
            row[j].text = v
    else:
        for j, v in enumerate([args.version, datetime.now().strftime("%d %b %y"), args.author, args.reviewer, "Release Version"]):
            t.rows[1].cells[j].text = v

    h(doc, "Document Sign-off", 2)
    t = doc.add_table(rows=3, cols=4)
    t.style = "Table Grid"
    for j, v in enumerate(["Role", "Name", "Signature", "Date"]):
        c = t.rows[0].cells[j]
        c.text = v
        for r in c.paragraphs[0].runs:
            r.bold = True
        set_cell_bg(c, "DDE6F0")
    for j, v in enumerate(["Author", "Reviewer"], start=1):
        t.rows[j].cells[0].text = v
        t.rows[j].cells[1].text = args.author if v == "Author" else args.reviewer

    # ── 执行摘要 ──
    doc.add_page_break()
    h(doc, "Executive Summary", 1)
    p = doc.add_paragraph(
        "The objective of this security assessment is to identify and exploit the vulnerabilities of the "
        "application, assess the security risks and provide recommendations in order to mitigate the "
        "identified risks."
    )
    p.alignment = WD_ALIGN_PARAGRAPH.JUSTIFY

    h(doc, "Project Scope", 2)
    doc.add_paragraph(f"The assessment was performed in the {args.env} environment. The target was: {args.target or 'N/A'}")

    h(doc, "Key Findings", 2)
    doc.add_paragraph(
        f"A total of {cnt['critical']} critical-, {cnt['high']} high-, {cnt['medium']} medium-, "
        f"{cnt['low']} low-risk findings were found. The following is a summary of the main findings:"
    )
    for f in findings[:8]:
        p = doc.add_paragraph(f["title"], style="List Bullet")
        p.runs[0].bold = True

    # ── 评估历史 ──
    doc.add_page_break()
    h(doc, "Security Assessment History", 1)
    if args.round == "final":
        doc.add_paragraph("Version 1.0")
        doc.add_paragraph(f"Initial Security Assessment ({args.initial_dates or args.dates or 'N/A'})")
        doc.add_paragraph(
            f"A security assessment report generated indicates the result of the first test. By providing this "
            f"report, the assessor acknowledges that there were {total} security issues open in the application."
        )
        closed = sum(1 for f in findings if str(f["status"]).lower() in ("closed", "fixed", "已修复"))
        fp = sum(1 for f in findings if "false" in str(f["status"]).lower())
        doc.add_paragraph(f"Version {args.version}")
        doc.add_paragraph(f"Final Security Assessment ({args.dates or 'N/A'})")
        doc.add_paragraph(
            f"This follow-up security assessment report presents the results of the second round of testing "
            f"conducted after the initial remediation efforts. {closed} of {total} findings were validated as "
            f"remediated through re-testing"
            + (f"; {fp} finding(s) were determined to be false positive." if fp else ".")
            + " Continued adherence to security best practices and regular assessments are recommended to "
              "maintain the integrity of the system."
        )
    else:
        doc.add_paragraph(f"Version {args.version}")
        doc.add_paragraph(f"Initial Security Assessment ({args.dates or 'N/A'})")
        doc.add_paragraph(
            f"A security assessment report generated indicates the result of the first test. By providing this "
            f"report, the assessor acknowledges that there are {total} security issues open in the application. "
            f"It is recommended that remedial work be taken to ensure the future operation of the system."
        )

    # ── 1 Overview ──
    doc.add_page_break()
    h(doc, "1 Overview", 1)
    h(doc, "1.1 Assessment Methodology", 2)
    for line in [
        "Phase 1 - Information Gathering: collect publicly available information about the target "
        "(network infrastructure, DNS, exposed services) to understand the environment and plan the assessment.",
        "Phase 2 - Vulnerability Identification & Prioritization: identify vulnerabilities through automated "
        "scanning and manual inspection, covering OWASP Top 10 test cases.",
        "Phase 3 - Exploitation & Reporting: validate findings with minimal proof-of-concept, assess business "
        "impact, and produce remediation guidance.",
    ]:
        doc.add_paragraph(line, style="List Number")

    h(doc, "1.2 Type of Tests", 2)
    for line in ["Client-side attacks: insecure data handling, unencrypted storage, insecure caching.",
                 "Network-side attacks: traffic inspection for information leakage.",
                 "Server-side attacks: injection, data tampering, session hijacking."]:
        doc.add_paragraph(line, style="List Bullet")

    h(doc, "1.3 Risk Level Classifications", 2)
    doc.add_paragraph("Severity is classified according to CVSS v4.0:")
    t = doc.add_table(rows=1, cols=2)
    t.style = "Table Grid"
    for j, v in enumerate(["SEVERITY RATING", "DESCRIPTION"]):
        c = t.rows[0].cells[j]
        c.text = v
        for r in c.paragraphs[0].runs:
            r.bold = True
        set_cell_bg(c, "DDE6F0")
    desc = {
        "critical": "Immediate, easily accessible threat of large-scale total compromise. Resolve as a matter of urgency.",
        "high": "Immediate threat of system compromise. Resolve as soon as possible.",
        "medium": "Should be resolved in a timely manner; often mitigatable in the short term.",
        "low": "Resolve if the improvement in security posture justifies the cost.",
        "info": "Included for completeness.",
    }
    for s in SEV_ORDER:
        cells = t.add_row().cells
        cells[0].text = SEV_LABEL[s]
        cells[1].text = desc[s]
        for r in cells[0].paragraphs[0].runs:
            r.bold = True

    h(doc, "1.4 Detailed Engagement Data", 2)
    kv_table(doc, [
        ("COMPANY NAME", args.client),
        ("TEST TYPE", args.title),
        ("TARGET", args.target or "N/A"),
        ("ENVIRONMENT", args.env),
        ("METHOD", args.method),
        ("TEST ACCOUNTS", args.accounts or "N/A"),
        ("TEST DATES", args.dates or "N/A"),
        ("FUNCTIONS IN-SCOPE", "All accessible functions"),
    ])

    h(doc, "1.5 Port Scanning Results", 2)
    t = doc.add_table(rows=1, cols=3)
    t.style = "Table Grid"
    for j, v in enumerate(["AVAILABLE PORT", "PROTOCOL", "SERVICE"]):
        c = t.rows[0].cells[j]
        c.text = v
        for r in c.paragraphs[0].runs:
            r.bold = True
        set_cell_bg(c, "DDE6F0")
    for row in [x for x in args.ports.split(";") if x.strip()]:
        parts = row.strip().split("/")
        cells = t.add_row().cells
        cells[0].text = parts[0] if parts else row
        cells[1].text = parts[1] if len(parts) > 1 else ""
        cells[2].text = " ".join(parts[2:]) if len(parts) > 2 else ""

    h(doc, "1.6 Result Summary", 2)
    t = doc.add_table(rows=1, cols=2)
    t.style = "Table Grid"
    for j, v in enumerate(["RISK LEVEL", "COUNT"]):
        c = t.rows[0].cells[j]
        c.text = v
        for r in c.paragraphs[0].runs:
            r.bold = True
        set_cell_bg(c, "DDE6F0")
    for s in SEV_ORDER:
        cells = t.add_row().cells
        cells[0].text = SEV_LABEL[s]
        cells[1].text = str(cnt[s])
    cells = t.add_row().cells
    cells[0].text = "GRAND TOTAL"
    cells[1].text = str(total)
    for r in cells[0].paragraphs[0].runs:
        r.bold = True

    h(doc, "1.7 Table of Findings", 2)
    t = doc.add_table(rows=1, cols=5)
    t.style = "Table Grid"
    for j, v in enumerate(["RISK ID", "VULNERABILITY", "CATEGORY", "RISK LEVEL", "STATUS"]):
        c = t.rows[0].cells[j]
        c.text = v
        for r in c.paragraphs[0].runs:
            r.bold = True
        set_cell_bg(c, "DDE6F0")
    for f in findings:
        cells = t.add_row().cells
        cells[0].text = f["id"]
        cells[1].text = f["title"]
        cells[2].text = f["cat"]
        cells[3].text = SEV_LABEL[f["sev"]]
        cells[4].text = f["status"]
        for r in cells[3].paragraphs[0].runs:
            r.bold = True
            r.font.color.rgb = SEV_COLOR[f["sev"]]

    # ── 2 Detailed Findings ──
    doc.add_page_break()
    h(doc, "2 Detailed Findings", 1)
    doc.add_paragraph(
        "This section of the document is technical and provides further detail about the items already "
        "discussed, for the purposes of remediation and risk assessment."
    )

    for f in findings:
        doc.add_paragraph()
        # 标题行：ID + 标题 + 等级
        t = doc.add_table(rows=1, cols=2)
        t.style = "Table Grid"
        left, right = t.rows[0].cells
        left.text = f"{f['id']} {f['title']}"
        for r in left.paragraphs[0].runs:
            r.bold = True
            r.font.size = Pt(11)
        right.text = SEV_LABEL[f["sev"]]
        right.width = Cm(3.0)
        for r in right.paragraphs[0].runs:
            r.bold = True
            r.font.color.rgb = SEV_COLOR[f["sev"]]
        right.paragraphs[0].alignment = WD_ALIGN_PARAGRAPH.CENTER

        doc.add_paragraph(f"CVSS v4.0 Base Score: {f['cvss']}    {f['vector']}")
        if args.round == "final" or str(f["status"]).lower() != "open":
            sp = doc.add_paragraph()
            sp.add_run("Status: ").bold = True
            sp.add_run(f["status"])
            if f.get("evidence_fix"):
                sp.add_run("    Verification: " + f["evidence_fix"])
        if f["url"]:
            p = doc.add_paragraph()
            p.add_run("Host/URL:\n").bold = True
            p.add_run(f["url"])

        p = doc.add_paragraph()
        p.add_run("Issue Description:\n").bold = True
        p.add_run(f["desc"] or "（待补充：复现过程与实测数据）")

        p = doc.add_paragraph()
        p.add_run("Impact:\n").bold = True
        p.add_run(f["impact"] or "（待补充：业务影响）")

        p = doc.add_paragraph()
        p.add_run("Recommendation:\n").bold = True
        p.add_run(f["rec"] or "（待补充：修复建议）")

        p = doc.add_paragraph()
        p.add_run("Classification:\n").bold = True
        p.add_run(f"Category: {f['cat']}\n")
        p.add_run("CWE IDs:")
        for cwe in f["cwes"]:
            doc.add_paragraph(cwe, style="List Bullet")
        p2 = doc.add_paragraph()
        p2.add_run("Reference:\n").bold = True
        p2.add_run(f"OWASP {f['aid']}:2021\n{OWASP_URL.get(f['aid'], 'https://owasp.org/Top10/')}")

    # ── 3 Appendix ──
    doc.add_page_break()
    h(doc, "3 Appendix", 1)
    h(doc, "3.1 Tools List", 2)
    t = doc.add_table(rows=1, cols=2)
    t.style = "Table Grid"
    for j, v in enumerate(["TOOLS USED", "DESCRIPTION"]):
        c = t.rows[0].cells[j]
        c.text = v
        for r in c.paragraphs[0].runs:
            r.bold = True
        set_cell_bg(c, "DDE6F0")
    tools = [
        ("BURP SUITE PRO", "Intercepting proxy and manual web application testing"),
        ("NUCLEI", "Template-based vulnerability and misconfiguration detection"),
        ("SUBFINDER", "Passive subdomain enumeration"),
        ("FFUF", "Directory and file brute force with auto-calibration"),
        ("SQLMAP", "SQL injection detection"),
        ("NMAP", "Port and service discovery"),
        ("OWASP DEPENDENCY-CHECK", "Software composition analysis (SCA)"),
    ]
    for a, b in tools:
        cells = t.add_row().cells
        cells[0].text = a
        cells[1].text = b

    h(doc, "3.2 Assessment Team", 2)
    kv_table(doc, [("Author", args.author), ("Reviewer", args.reviewer)])

    add_page_number_footer(sec)
    doc.save(args.output)
    print(f"written: {args.output}  findings={total} "
          f"(C{cnt['critical']}/H{cnt['high']}/M{cnt['medium']}/L{cnt['low']}/I{cnt['info']})")


if __name__ == "__main__":
    main()



