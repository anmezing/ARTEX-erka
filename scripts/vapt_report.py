#!/usr/bin/env python3
"""把 ARTEX 导出的 findings JSON 转成可交付的 VAPT 报告。

用法:
    python3 vapt_report.py findings.json [-o report.md]

输入兼容两种结构:
    {"findings": [ {...}, ... ]}   或   [ {...}, ... ]

每条 finding 认这些字段（缺失会尽力兜底）:
    title/name, severity, cvss, asset/target/host, url/endpoint,
    description, impact, steps/repro, evidence, remediation/fix, owasp, cwe

输出:
    report.md  —— 执行摘要 + 分级统计 + 明细（含 CVSS / OWASP / CWE 映射）
"""
import argparse
import json
import re
import sys
from datetime import datetime

# 风险等级 → 默认 CVSS（当记录里没有 CVSS 时兜底）
SEV_CVSS = {"critical": 9.5, "high": 8.0, "medium": 5.5, "low": 2.5, "info": 0.0}
SEV_CN = {"critical": "严重", "high": "高危", "medium": "中危", "low": "低危", "info": "信息"}
SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}

# 关键词 → OWASP Top 10 (2021)
OWASP_RULES = [
    (r"sql|注入|injection|sqli", "A03:2021 – Injection"),
    (r"xss|跨站脚本|cross-site", "A03:2021 – Injection"),
    (r"命令注入|command injection|rce|代码执行", "A03:2021 – Injection"),
    (r"反序列化|deserial", "A08:2021 – Software and Data Integrity Failures"),
    (r"越权|idor|未授权|unauthorized|权限", "A01:2021 – Broken Access Control"),
    (r"路径穿越|traversal|任意文件|file read|lfi", "A01:2021 – Broken Access Control"),
    (r"ssrf|服务端请求伪造", "A10:2021 – Server-Side Request Forgery"),
    (r"上传|upload", "A04:2021 – Insecure Design"),
    (r"配置|config|默认口令|弱口令|弱密码|header|cors|tls", "A05:2021 – Security Misconfiguration"),
    (r"组件|依赖|版本|依赖库|cve-", "A06:2021 – Vulnerable and Outdated Components"),
    (r"认证|登录|会话|session|jwt|cookie|token|mfa", "A07:2021 – Identification and Authentication Failures"),
    (r"日志|监控|审计", "A09:2021 – Security Logging and Monitoring Failures"),
]

# 关键词 → CWE
CWE_RULES = [
    (r"sql|sqli|注入点", "CWE-89"),
    (r"xss|跨站脚本", "CWE-79"),
    (r"命令注入|command injection", "CWE-78"),
    (r"路径穿越|traversal", "CWE-22"),
    (r"任意文件读取|lfi", "CWE-98"),
    (r"ssrf", "CWE-918"),
    (r"越权|idor|未授权", "CWE-639"),
    (r"上传", "CWE-434"),
    (r"弱口令|默认口令|暴力", "CWE-521"),
    (r"敏感信息|信息泄露|泄露", "CWE-200"),
    (r"反序列化", "CWE-502"),
    (r"csrf", "CWE-352"),
    (r"jwt|令牌", "CWE-347"),
]


def pick(d, *keys, default=""):
    for k in keys:
        v = d.get(k)
        if v:
            return v
    return default


def norm_sev(s):
    s = str(s or "").strip().lower()
    m = {"严重": "critical", "高危": "high", "中危": "medium", "低危": "low", "信息": "info",
         "critical": "critical", "high": "high", "medium": "medium", "low": "low", "info": "info"}
    return m.get(s, "medium")


def guess_owasp(text):
    for pat, cat in OWASP_RULES:
        if re.search(pat, text, re.I):
            return cat
    return "未分类"


def guess_cwe(text):
    for pat, cwe in CWE_RULES:
        if re.search(pat, text, re.I):
            return cwe
    return ""


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("input")
    ap.add_argument("-o", "--output", default="vapt-report.md")
    ap.add_argument("--title", default="VAPT 测试报告")
    args = ap.parse_args()

    with open(args.input, "r", encoding="utf-8") as f:
        raw = json.load(f)
    items = raw.get("findings") if isinstance(raw, dict) else raw
    if not isinstance(items, list):
        print("输入格式不认识：需要 findings 数组", file=sys.stderr)
        sys.exit(1)

    rows = []
    for it in items:
        title = pick(it, "title", "name", "vuln", default="未命名发现")
        desc = pick(it, "description", "detail", "summary")
        impact = pick(it, "impact", "risk")
        steps = pick(it, "steps", "repro", "reproduce", "poc")
        evidence = pick(it, "evidence", "request", "payload")
        fix = pick(it, "remediation", "fix", "solution", "suggestion")
        blob = " ".join(map(str, [title, desc, impact]))

        sev = norm_sev(pick(it, "severity", "level", "risk_level"))
        cvss = it.get("cvss") or it.get("cvss_score")
        try:
            cvss = float(cvss) if cvss not in (None, "", 0) else SEV_CVSS[sev]
        except (TypeError, ValueError):
            cvss = SEV_CVSS[sev]

        rows.append({
            "title": title,
            "severity": sev,
            "cvss": cvss,
            "asset": pick(it, "asset", "target", "host", "ip"),
            "url": pick(it, "url", "endpoint", "path"),
            "desc": desc,
            "impact": impact,
            "steps": steps,
            "evidence": evidence,
            "fix": fix,
            "owasp": pick(it, "owasp") or guess_owasp(blob),
            "cwe": pick(it, "cwe") or guess_cwe(blob),
        })

    rows.sort(key=lambda r: (SEV_ORDER[r["severity"]], -r["cvss"]))
    cnt = {k: sum(1 for r in rows if r["severity"] == k) for k in SEV_ORDER}

    out = []
    w = out.append
    w(f"# {args.title}")
    w("")
    w(f"- 生成时间：{datetime.now().strftime('%Y-%m-%d %H:%M')}")
    w(f"- 发现总数：**{len(rows)}**")
    w(f"- 分级：严重 {cnt['critical']} / 高危 {cnt['high']} / 中危 {cnt['medium']} / 低危 {cnt['low']} / 信息 {cnt['info']}")
    if rows:
        w(f"- 最高 CVSS：**{max(r['cvss'] for r in rows)}**")
    w("")
    w("## 一、风险概览")
    w("")
    w("| 等级 | 数量 | 主要类型 |")
    w("|---|---:|---|")
    for sev in ("critical", "high", "medium", "low", "info"):
        sub = [r for r in rows if r["severity"] == sev]
        if not sub:
            continue
        cats = sorted({r["owasp"].split("–")[-1].strip() for r in sub})
        w(f"| {SEV_CN[sev]} | {len(sub)} | {', '.join(cats[:4])} |")
    w("")
    w("## 二、明细")
    w("")
    for i, r in enumerate(rows, 1):
        w(f"### {i}. {r['title']}")
        w("")
        w(f"- **等级**：{SEV_CN[r['severity']]}（CVSS {r['cvss']}）")
        if r["asset"]:
            w(f"- **资产**：{r['asset']}")
        if r["url"]:
            w(f"- **接口**：`{r['url']}`")
        w(f"- **分类**：{r['owasp']}" + (f" / {r['cwe']}" if r["cwe"] else ""))
        if r["desc"]:
            w(f"\n**描述**：{r['desc']}")
        if r["impact"]:
            w(f"\n**影响**：{r['impact']}")
        if r["steps"]:
            w(f"\n**复现步骤**：\n\n{r['steps']}")
        if r["evidence"]:
            w(f"\n**证据**：\n\n```\n{r['evidence']}\n```")
        if r["fix"]:
            w(f"\n**修复建议**：{r['fix']}")
        w("")
    w("---")
    w("")
    w("> CVSS 为记录缺失时按等级兜底估算，交付前请逐条校准；OWASP/CWE 由关键词映射得出，需人工确认。")

    with open(args.output, "w", encoding="utf-8") as f:
        f.write("\n".join(out))
    print(f"written: {args.output}  findings={len(rows)} sev={cnt}")


if __name__ == "__main__":
    main()
