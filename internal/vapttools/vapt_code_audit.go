package vapttools

import (
	"context"
	"encoding/json"
	"strconv"
	"strings"

	actool "github.com/Autumn-27/norma/tool"
)

// NewSASTScan 静态应用安全测试（semgrep）。
func NewSASTScan() actool.CoreTool {
	return actool.Build(actool.Spec{
		Name: "sast_scan",
		Description: "对源码目录做静态应用安全测试（semgrep），返回按严重度分组的规则命中：" +
			"注入、SSRF、路径穿越、反序列化、加密误用、框架配置错误、访问控制缺失等。白盒阶段使用。",
		Prompt: `参数：
- path: 沙箱内可访问的源码目录，例如 /w/repo
- config: 可选，规则路径，默认 /opt/semgrep-rules（镜像内置，离线可用）；也可指定语言子目录如 /opt/semgrep-rules/java、/opt/semgrep-rules/php、/opt/semgrep-rules/golang
- severity: 可选，逗号分隔，默认 ERROR,WARNING
- max_findings: 可选，最多返回条数，默认 40，最大 200

返回：命中数、按严重度统计、按规则分组的前 N 条（规则ID / 严重度 / 文件:行 / 消息摘要）。

使用建议：
1. 优先看注入、认证/授权缺失、硬编码凭据、反序列化类规则；
2. 每条命中必须回到源码确认（规则可能误报，尤其是框架特定规则）；
3. 结论用 record_fact 记录（规则 + 文件:行 + 定性），确认可利用再 record_finding；
4. 检查"注解/配置是否失效"这类问题（如 @PermitAll 误用）时，要让结果落到具体文件行，再读源码确认语义。`,
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"path":         map[string]any{"type": "string", "description": "源码目录"},
				"config":       map[string]any{"type": "string", "description": "可选，规则集，默认 p/security-audit"},
				"severity":     map[string]any{"type": "string", "description": "可选，默认 ERROR,WARNING"},
				"max_findings": map[string]any{"type": "integer", "description": "可选，默认 40"},
				"timeout_ms":   map[string]any{"type": "integer", "description": "可选，默认 900000"},
			},
			"required": []string{"path"},
		},
		ReadOnly:   func(json.RawMessage) bool { return true },
		Concurrent: func(json.RawMessage) bool { return false },
		Run:        runSAST,
	})
}

const semgrepSummary = `
import json,sys,collections
try:
    d=json.load(open(sys.argv[1]))
except Exception as e:
    print("NO_OUTPUT", e); sys.exit(0)
res=d.get("results") or []
sev=collections.Counter((r.get("extra",{}).get("severity") or "?").upper() for r in res)
print("findings=%d" % len(res))
print("by_severity=" + json.dumps(dict(sev)))
print("errors=%d" % len(d.get("errors") or []))
limit=int(sys.argv[2]) if len(sys.argv)>2 else 40
for r in res[:limit]:
    ex=r.get("extra",{})
    msg=" ".join((ex.get("message") or "").split())[:110]
    print("- [%s] %s | %s:%s | %s" % (ex.get("severity","?"), r.get("check_id","?"), r.get("path","?"), (r.get("start") or {}).get("line","?"), msg))
`

func runSAST(ctx context.Context, raw json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
	var in struct {
		Path        string `json:"path"`
		Config      string `json:"config"`
		Severity    string `json:"severity"`
		MaxFindings int    `json:"max_findings"`
		TimeoutMs   int    `json:"timeout_ms"`
	}
	if err := json.Unmarshal(raw, &in); err != nil {
		return actool.Errorf("参数解析失败: " + err.Error()), nil
	}
	p := strings.TrimSpace(in.Path)
	if p == "" {
		return actool.Errorf("path 不能为空"), nil
	}
	cfg := strings.TrimSpace(in.Config)
	if cfg == "" {
		cfg = "/opt/semgrep-rules"
	}
	sev := strings.TrimSpace(in.Severity)
	if sev == "" {
		sev = "ERROR,WARNING"
	}
	limit := clamp(in.MaxFindings, 40, 200)
	timeout := clamp(in.TimeoutMs, 900000, 1800000)

	out := "/tmp/semgrep.json"
	var sevFlags strings.Builder
	for _, one := range strings.Split(sev, ",") {
		if v := strings.TrimSpace(one); v != "" {
			sevFlags.WriteString(" --severity " + quote(v))
		}
	}
	cmd := "rm -f " + out + "; semgrep --json --quiet --metrics=off --config " + quote(cfg) + sevFlags.String() +
		" --max-target-bytes 2000000 --output " + out + " " + quote(p) +
		" >/dev/null 2>/tmp/semgrep.err || { echo SEMGREP_FAILED; tail -5 /tmp/semgrep.err; }\n"
	cmd += "python3 - " + quote(out) + " " + strconv.Itoa(limit) + " <<'PYEOF'\n" + semgrepSummary + "\nPYEOF\n"

	res, err := runBash(ctx, cmd, timeout, tc)
	if err != nil {
		return res, err
	}
	head := actool.Text("SAST 结果（semgrep，命中需回源码确认）：\n\n")
	head.Content = append(head.Content, res.Content...)
	head.IsError = res.IsError
	return head, nil
}

// NewSecretScan 硬编码凭据/密钥扫描（gitleaks）。
func NewSecretScan() actool.CoreTool {
	return actool.Build(actool.Spec{
		Name: "secret_scan",
		Description: "扫描源码目录中的硬编码凭据、API Key、私钥、令牌（gitleaks），" +
			"返回文件、行号、规则与脱敏后的匹配片段；可选扫描 git 历史。",
		Prompt: `参数：
- path: 沙箱内源码/仓库目录
- history: 可选，true 时扫描 git 历史（需要 .git）；默认 false 只扫工作区
- max_findings: 可选，默认 50

返回：泄露条目数、按规则统计、前 N 条（规则 / 文件:行 / 脱敏片段 / 说明）。

注意：
1. 命中的密钥要**先在测试环境验证是否有效**（能换 token/登录才算真泄露）；
2. 报告里只写脱敏片段（前4后4），不要整段粘贴；
3. 密码哈希（bcrypt/argon2）命中不等于可破解，需评估是否可猜（如统一初始口令）。`,
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"path":         map[string]any{"type": "string", "description": "源码/仓库目录"},
				"history":      map[string]any{"type": "boolean", "description": "可选，扫描 git 历史"},
				"max_findings": map[string]any{"type": "integer", "description": "可选，默认 50"},
				"timeout_ms":   map[string]any{"type": "integer", "description": "可选，默认 600000"},
			},
			"required": []string{"path"},
		},
		ReadOnly:   func(json.RawMessage) bool { return true },
		Concurrent: func(json.RawMessage) bool { return false },
		Run:        runSecretScan,
	})
}

const gitleaksSummary = `
import json,sys,collections
try:
    d=json.load(open(sys.argv[1]))
except Exception as e:
    print("NO_OUTPUT", e); sys.exit(0)
if isinstance(d, dict): d=d.get("findings") or []
cnt=collections.Counter(x.get("RuleID") or x.get("ruleID") or "?" for x in d)
print("leaks=%d" % len(d))
print("by_rule=" + json.dumps(dict(cnt)))
limit=int(sys.argv[2]) if len(sys.argv)>2 else 50
def mask(s):
    s=str(s or "")
    return s if len(s)<=10 else s[:4]+"…"+s[-4:]
for x in d[:limit]:
    print("- %s | %s:%s | %s" % (x.get("RuleID") or x.get("ruleID"), x.get("File") or x.get("file"), x.get("StartLine") or x.get("startLine"), mask(x.get("Secret") or x.get("secret"))))
`

func runSecretScan(ctx context.Context, raw json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
	var in struct {
		Path        string `json:"path"`
		History     bool   `json:"history"`
		MaxFindings int    `json:"max_findings"`
		TimeoutMs   int    `json:"timeout_ms"`
	}
	if err := json.Unmarshal(raw, &in); err != nil {
		return actool.Errorf("参数解析失败: " + err.Error()), nil
	}
	p := strings.TrimSpace(in.Path)
	if p == "" {
		return actool.Errorf("path 不能为空"), nil
	}
	limit := clamp(in.MaxFindings, 50, 500)
	timeout := clamp(in.TimeoutMs, 600000, 1800000)
	out := "/tmp/gitleaks.json"

	cmd := "rm -f " + out + "; gitleaks detect --source " + quote(p) + " --report-format json --report-path " + out
	if !in.History {
		cmd += " --no-git"
	}
	cmd += " --exit-code 0 >/dev/null 2>/tmp/gitleaks.err || { echo GITLEAKS_FAILED; tail -5 /tmp/gitleaks.err; }\n"
	cmd += "python3 - " + quote(out) + " " + strconv.Itoa(limit) + " <<'PYEOF'\n" + gitleaksSummary + "\nPYEOF\n"

	res, err := runBash(ctx, cmd, timeout, tc)
	if err != nil {
		return res, err
	}
	head := actool.Text("密钥泄露扫描结果（gitleaks，片段已脱敏；需验证有效性）：\n\n")
	head.Content = append(head.Content, res.Content...)
	head.IsError = res.IsError
	return head, nil
}
