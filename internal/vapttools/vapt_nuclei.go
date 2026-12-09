package vapttools

import (
	"context"
	"encoding/json"
	"strconv"
	"strings"

	actool "github.com/Autumn-27/norma/tool"
)

// NewNucleiScan 基于模板做已知漏洞/配置检测。
func NewNucleiScan() actool.CoreTool {
	return actool.Build(actool.Spec{
		Name: "nuclei_scan",
		Description: "用 nuclei 模板对单个目标做已知漏洞与错误配置检测（CVE、默认口令、敏感文件、配置缺陷等），" +
			"返回按严重度排序的命中摘要。适合接在资产发现之后做广度覆盖。",
		Prompt: `参数：
- target: 目标 URL 或域名，例如 https://example.com 或 192.168.0.133:6302
- severity: 可选，逗号分隔，默认 critical,high,medium；可用 low,info
- tags: 可选，模板标签过滤，例如 cve,rce,exposure
- rate_limit: 可选，每秒请求数，默认 50，最大 500
- timeout_ms: 可选，默认 600000，最大 1800000

返回：命中数、严重度分布、前 30 条（严重度 / 模板ID / 名称 / 匹配位置）。

注意：
1. 误报常见来源：WAF 拦截页、软 404、模板版本差异，结论必须复核；
2. 先用 severity=critical,high 缩小范围，再决定是否全量；
3. 命中 RCE/文件上传类模板后是否深入验证，由你按任务约束判断（只读优先）。`,
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"target":     map[string]any{"type": "string", "description": "目标 URL 或域名"},
				"severity":   map[string]any{"type": "string", "description": "可选，逗号分隔，默认 critical,high,medium"},
				"tags":       map[string]any{"type": "string", "description": "可选，模板标签过滤，如 cve,rce,exposure"},
				"rate_limit": map[string]any{"type": "integer", "description": "可选，每秒请求数，默认 50"},
				"timeout_ms": map[string]any{"type": "integer", "description": "可选，默认 600000"},
			},
			"required": []string{"target"},
		},
		ReadOnly:   func(json.RawMessage) bool { return false },
		Concurrent: func(json.RawMessage) bool { return true },
		Run:        runNuclei,
	})
}

const nucleiSummary = `
import json,sys,collections
p=sys.argv[1]
rows=[]
try:
    for line in open(p, encoding="utf-8", errors="replace"):
        line=line.strip()
        if not line: continue
        try: rows.append(json.loads(line))
        except Exception: pass
except FileNotFoundError:
    print("NO_OUTPUT"); sys.exit(0)
sev=collections.Counter((r.get("info",{}).get("severity") or "unknown").lower() for r in rows)
print("hits=%d" % len(rows))
print("severity=" + json.dumps(dict(sev)))
seen=set()
for r in rows[:30]:
    info=r.get("info",{})
    tid=r.get("template-id") or info.get("name") or "?"
    if tid in seen: continue
    seen.add(tid)
    print("- [%s] %s | %s | %s" % (info.get("severity","?"), tid, info.get("name","")[:60], r.get("matched-at") or r.get("host","")))
`

func runNuclei(ctx context.Context, raw json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
	var in struct {
		Target    string `json:"target"`
		Severity  string `json:"severity"`
		Tags      string `json:"tags"`
		RateLimit int    `json:"rate_limit"`
		TimeoutMs int    `json:"timeout_ms"`
	}
	if err := json.Unmarshal(raw, &in); err != nil {
		return actool.Errorf("参数解析失败: " + err.Error()), nil
	}
	target := strings.TrimSpace(in.Target)
	if target == "" {
		return actool.Errorf("target 不能为空"), nil
	}
	sev := strings.TrimSpace(in.Severity)
	if sev == "" {
		sev = "critical,high,medium"
	}
	rate := clamp(in.RateLimit, 50, 500)
	timeout := clamp(in.TimeoutMs, 600000, 1800000)
	out := "/tmp/nuclei-out.jsonl"

	var b strings.Builder
	b.WriteString("TPL=/opt/nuclei-templates; [ -n \"$(ls -A /opt/nuclei-templates-extra 2>/dev/null)\" ] && TPL=/opt/nuclei-templates-extra; ")
	b.WriteString("rm -f " + out + "; ")
	b.WriteString("nuclei -u " + quote(target) + " -jsonl -o " + out + " -silent -no-color")
	b.WriteString(" -t \"$TPL\"")
	b.WriteString(" -severity " + quote(sev) + " -rate-limit " + strconv.Itoa(rate))
	if t := strings.TrimSpace(in.Tags); t != "" {
		b.WriteString(" -tags " + quote(t))
	}
	b.WriteString(" >/dev/null 2>/tmp/nuclei.err || { echo NUCLEI_FAILED; tail -5 /tmp/nuclei.err; }\n")
	b.WriteString("python3 - " + quote(out) + " <<'PYEOF'\n" + nucleiSummary + "\nPYEOF\n")

	res, err := runBash(ctx, b.String(), timeout, tc)
	if err != nil {
		return res, err
	}
	head := actool.Text("nuclei 扫描结果（命中需复核）：\n\n")
	head.Content = append(head.Content, res.Content...)
	head.IsError = res.IsError
	return head, nil
}

// NewSubdomainEnum 子域枚举。
func NewSubdomainEnum() actool.CoreTool {
	return actool.Build(actool.Spec{
		Name:        "subdomain_enum",
		Description: "用 subfinder 被动枚举域名的子域，返回去重后的主机列表（限量），用于扩大资产面。",
		Prompt: `参数：
- domain: 根域名，例如 example.com
- all_sources: 可选，true 表示启用全部数据源（更慢更全），默认 false
- timeout_ms: 可选，默认 180000

返回：子域数量 + 前 200 条。
注意：被动枚举结果可能包含已下线/不属于目标的记录，需结合解析结果与资产归属判断。`,
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"domain":      map[string]any{"type": "string", "description": "根域名，如 example.com"},
				"all_sources": map[string]any{"type": "boolean", "description": "可选，启用全部数据源（更慢）"},
				"timeout_ms":  map[string]any{"type": "integer", "description": "可选，默认 180000"},
			},
			"required": []string{"domain"},
		},
		ReadOnly:   func(json.RawMessage) bool { return true },
		Concurrent: func(json.RawMessage) bool { return true },
		Run:        runSubfinder,
	})
}

func runSubfinder(ctx context.Context, raw json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
	var in struct {
		Domain     string `json:"domain"`
		AllSources bool   `json:"all_sources"`
		TimeoutMs  int    `json:"timeout_ms"`
	}
	if err := json.Unmarshal(raw, &in); err != nil {
		return actool.Errorf("参数解析失败: " + err.Error()), nil
	}
	d := strings.TrimSpace(in.Domain)
	if d == "" {
		return actool.Errorf("domain 不能为空"), nil
	}
	timeout := clamp(in.TimeoutMs, 180000, 900000)
	cmd := "subfinder -d " + quote(d) + " -silent -no-color"
	if in.AllSources {
		cmd += " -all"
	}
	cmd += " 2>/dev/null | sort -u | tee /tmp/subs.txt | wc -l | sed 's/^/subdomains=/' ; head -200 /tmp/subs.txt"
	res, err := runBash(ctx, cmd, timeout, tc)
	if err != nil {
		return res, err
	}
	head := actool.Text("子域枚举结果（被动源，需复核归属）：\n\n")
	head.Content = append(head.Content, res.Content...)
	head.IsError = res.IsError
	return head, nil
}
