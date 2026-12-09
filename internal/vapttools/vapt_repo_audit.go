package vapttools

import (
	"context"
	"encoding/json"
	"strings"

	actool "github.com/Autumn-27/norma/tool"
)

// NewRepoAudit 一键源码审计：拉仓库 → SAST + 密钥 + SCA → 汇总。
//
// 存在的意义：把「clone → semgrep → gitleaks → dependency-check → 汇总」四步合成一次调用，
// 使用者只需要给一个 git URL 或本地路径。
func NewRepoAudit() actool.CoreTool {
	return actool.Build(actool.Spec{
		Name: "repo_audit",
		Description: "一键源码审计：接受 git 仓库 URL 或沙箱内路径，自动拉取代码并依次执行 " +
			"SAST（semgrep）、硬编码凭据扫描（gitleaks，含 git 历史）、依赖 CVE（Dependency-Check），" +
			"返回三段汇总。白盒阶段的入口工具。",
		Prompt: `参数：
- repo: git 仓库 URL（https:// 或 git@）或沙箱内已有路径（如 /w/src）
- branch: 可选，分支/标签，默认仓库默认分支
- use_proxy: 可选，GitHub 走 gh-proxy 加速，默认 true
- skip_sca: 可选，跳过依赖扫描（仓库很大时用），默认 false
- timeout_ms: 可选，默认 1800000（30 分钟）

返回：代码规模、SAST 命中（按严重度）、密钥命中数、依赖 CVE（CVSS≥9 的数量）、各部分 Top 条目。

使用建议：
1. 先看汇总决定深入哪块，不要一次性把所有条目读进上下文；
2. 每条命中都要回到 文件:行 确认语义（尤其注解类规则）；
3. 密钥命中要验证有效性；依赖 CVE 要确认组件是否真的在运行；
4. 结论按 A1..An 编号，写进 record_fact / record_finding。`,
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"repo":       map[string]any{"type": "string", "description": "git URL 或沙箱内路径"},
				"branch":     map[string]any{"type": "string", "description": "可选，分支/标签"},
				"use_proxy":  map[string]any{"type": "boolean", "description": "可选，GitHub 走加速代理，默认 true"},
				"skip_sca":   map[string]any{"type": "boolean", "description": "可选，跳过依赖扫描"},
				"timeout_ms": map[string]any{"type": "integer", "description": "可选，默认 1800000"},
			},
			"required": []string{"repo"},
		},
		ReadOnly:   func(json.RawMessage) bool { return false }, // 会 clone 到工作区
		Concurrent: func(json.RawMessage) bool { return false },
		Run:        runRepoAudit,
	})
}

const repoAuditSummary = `
import json, os, glob, sys, collections, subprocess

src, out = sys.argv[1], sys.argv[2]
def load(p):
    try:
        return json.load(open(p, encoding="utf-8", errors="replace"))
    except Exception:
        return None

# 代码规模
files = subprocess.run(["sh","-c","find %s -type f \\( -name '*.java' -o -name '*.go' -o -name '*.py' -o -name '*.js' -o -name '*.ts' -o -name '*.tsx' -o -name '*.php' -o -name '*.kt' -o -name '*.swift' \\) | wc -l" % src],
                       capture_output=True, text=True).stdout.strip()
print("source_files=%s" % (files or "0"))

# SAST
se = load(os.path.join(out, "semgrep.json"))
if se:
    r = se.get("results") or []
    sev = collections.Counter((x.get("extra",{}).get("severity") or "?").upper() for x in r)
    print("sast_findings=%d by_severity=%s" % (len(r), json.dumps(dict(sev))))
    seen = set()
    for x in r:
        cid = x.get("check_id")
        if cid in seen: continue
        seen.add(cid)
        print("  [SAST] %s %s %s:%s" % (x.get("extra",{}).get("severity"), cid, x.get("path"), (x.get("start") or {}).get("line")))
        if len(seen) >= 15: break
else:
    print("sast_findings=SKIPPED")

# secrets
gl = load(os.path.join(out, "gitleaks.json"))
if gl is not None:
    if isinstance(gl, dict): gl = gl.get("findings") or []
    cnt = collections.Counter((x.get("RuleID") or x.get("ruleID") or "?") for x in gl)
    print("secrets=%d by_rule=%s" % (len(gl), json.dumps(dict(cnt))))
    for x in gl[:10]:
        print("  [SECRET] %s %s:%s" % (x.get("RuleID") or x.get("ruleID"), x.get("File") or x.get("file"), x.get("StartLine") or x.get("startLine")))
else:
    print("secrets=SKIPPED")

# SCA
dc = load(os.path.join(out, "dependency-check-report.json"))
if dc:
    deps = dc.get("dependencies") or []
    vs = [v for d in deps for v in (d.get("vulnerabilities") or [])]
    def sc(v):
        for k in ("cvssv3","cvssv2"):
            o = v.get(k) or {}
            if isinstance(o, dict) and o.get("baseScore"): return float(o["baseScore"])
        return 0.0
    crit = [v for v in vs if sc(v) >= 9.0]
    print("dependencies=%d vuln_entries=%d cvss_ge_9=%d" % (len(deps), len(vs), len(crit)))
    for v in crit[:8]:
        print("  [SCA] %.1f %s" % (sc(v), v.get("name")))
else:
    print("dependencies=SKIPPED")
`

func runRepoAudit(ctx context.Context, raw json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
	var in struct {
		Repo      string `json:"repo"`
		Branch    string `json:"branch"`
		UseProxy  *bool  `json:"use_proxy"`
		SkipSCA   bool   `json:"skip_sca"`
		TimeoutMs int    `json:"timeout_ms"`
	}
	if err := json.Unmarshal(raw, &in); err != nil {
		return actool.Errorf("参数解析失败: " + err.Error()), nil
	}
	repo := strings.TrimSpace(in.Repo)
	if repo == "" {
		return actool.Errorf("repo 不能为空"), nil
	}
	timeout := clamp(in.TimeoutMs, 1800000, 3600000)
	useProxy := true
	if in.UseProxy != nil {
		useProxy = *in.UseProxy
	}

	isRemote := strings.HasPrefix(repo, "http://") || strings.HasPrefix(repo, "https://") || strings.HasPrefix(repo, "git@")

	var b strings.Builder
	b.WriteString("set -u\nSRC=/w/audit-src; OUT=/tmp/audit-out; rm -rf \"$SRC\" \"$OUT\"; mkdir -p \"$OUT\"\n")

	if isRemote {
		url := repo
		if useProxy && strings.Contains(url, "github.com") && strings.HasPrefix(url, "https://") {
			url = "https://gh-proxy.com/" + url
		}
		branchFlag := ""
		if br := strings.TrimSpace(in.Branch); br != "" {
			branchFlag = " -b " + quote(br)
		}
		// 先浅克隆（含最近提交历史，gitleaks 能扫到）
		b.WriteString("echo '[1/4] cloning…'\n")
		b.WriteString("git clone --depth 50" + branchFlag + " " + quote(url) + " \"$SRC\" 2>&1 | tail -2 || { echo CLONE_FAILED; exit 1; }\n")
	} else {
		b.WriteString("echo '[1/4] 使用本地路径'\n")
		b.WriteString("SRC=" + quote(repo) + "\n")
		b.WriteString("[ -d \"$SRC\" ] || { echo PATH_NOT_FOUND; exit 1; }\n")
	}

	// SAST
	b.WriteString("echo '[2/4] semgrep…'\n")
	b.WriteString("semgrep --json --quiet --metrics=off --config /opt/semgrep-rules --severity ERROR --severity WARNING " +
		"--max-target-bytes 2000000 --output \"$OUT/semgrep.json\" \"$SRC\" >/dev/null 2>\"$OUT/semgrep.err\" || true\n")

	// secrets
	b.WriteString("echo '[3/4] gitleaks…'\n")
	b.WriteString("if [ -d \"$SRC/.git\" ]; then GLARGS=\"\"; else GLARGS=\"--no-git\"; fi\n")
	b.WriteString("gitleaks detect --source \"$SRC\" --report-format json --report-path \"$OUT/gitleaks.json\" " +
		"$GLARGS --exit-code 0 >/dev/null 2>\"$OUT/gitleaks.err\" || true\n")

	// SCA
	if in.SkipSCA {
		b.WriteString("echo '[4/4] 跳过依赖扫描'\n")
	} else {
		b.WriteString("echo '[4/4] dependency-check…'\n")
		b.WriteString("sed -i 's/^SCA_SRC_MARK.*//' /dev/null 2>/dev/null || true\n")
		b.WriteString("/opt/dependency-check/bin/dependency-check.sh --project audit --scan \"$SRC\" " +
			"--data /opt/sca-data --format JSON --out \"$OUT\" " +
			"--noupdate --disableCentral --disableOssIndex --disableVersionCheck --failOnCVSS 11 " +
			"${NVD_API_KEY:+--nvdApiKey \"$NVD_API_KEY\"} >/dev/null 2>\"$OUT/dc.err\" || true\n")
	}

	b.WriteString("echo '=== SUMMARY ==='\n")
	b.WriteString("python3 - \"$SRC\" \"$OUT\" <<'PYEOF'\n" + repoAuditSummary + "\nPYEOF\n")

	res, err := runBash(ctx, b.String(), timeout, tc)
	if err != nil {
		return res, err
	}
	head := actool.Text("源码审计汇总（repo=" + repo + "）：\n\n")
	head.Content = append(head.Content, res.Content...)
	head.IsError = res.IsError
	return head, nil
}
