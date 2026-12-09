package vapttools

import (
	"context"
	"encoding/json"
	"strconv"
	"strings"

	actool "github.com/Autumn-27/norma/tool"
)

// NewDirBrute 目录/文件爆破。
func NewDirBrute() actool.CoreTool {
	return actool.Build(actool.Spec{
		Name:        "dir_brute",
		Description: "用 ffuf 对目标做目录/文件爆破，返回命中路径与状态码、长度、重定向目标，用于发现隐藏入口与备份文件。",
		Prompt: `参数：
- url: 目标地址，FUZZ 位置会自动补，例如 https://example.com 或 https://example.com/app/FUZZ
- wordlist: 可选，默认 /opt/wordlists/common.txt
- extensions: 可选，追加扩展名，例如 php,js,bak,zip
- threads: 可选，并发数，默认 40，最大 200
- timeout_ms: 可选，默认 600000

返回：命中数 + 前 60 条（状态码 / 长度 / 路径）。

注意：
1. 控制并发与速率，避免把目标打挂（任务里通常限制 5~50）；
2. 302/403 也可能是真实入口，别只看 200；
3. 命中备份文件（.bak/.zip/.git）要读取内容确认是否泄露敏感信息。`,
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"url":        map[string]any{"type": "string", "description": "目标地址，可含 FUZZ"},
				"wordlist":   map[string]any{"type": "string", "description": "可选，字典路径，默认 /opt/wordlists/common.txt"},
				"extensions": map[string]any{"type": "string", "description": "可选，扩展名，逗号分隔"},
				"threads":    map[string]any{"type": "integer", "description": "可选，并发数，默认 40"},
				"timeout_ms": map[string]any{"type": "integer", "description": "可选，默认 600000"},
			},
			"required": []string{"url"},
		},
		ReadOnly:   func(json.RawMessage) bool { return false },
		Concurrent: func(json.RawMessage) bool { return false },
		Run:        runDirBrute,
	})
}

const ffufSummary = `
import json,sys
try:
    d=json.load(open(sys.argv[1]))
except Exception:
    print("NO_OUTPUT"); sys.exit(0)
rows=d.get("results") or []
print("hits=%d" % len(rows))
for r in rows[:60]:
    print("- %s %s len=%s %s" % (r.get("status"), r.get("url","")[:110], r.get("length"), (r.get("redirectlocation") or "")[:60]))
`

func runDirBrute(ctx context.Context, raw json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
	var in struct {
		URL        string `json:"url"`
		Wordlist   string `json:"wordlist"`
		Extensions string `json:"extensions"`
		Threads    int    `json:"threads"`
		TimeoutMs  int    `json:"timeout_ms"`
	}
	if err := json.Unmarshal(raw, &in); err != nil {
		return actool.Errorf("参数解析失败: " + err.Error()), nil
	}
	u := strings.TrimSpace(in.URL)
	if u == "" {
		return actool.Errorf("url 不能为空"), nil
	}
	if !strings.Contains(u, "FUZZ") {
		u = strings.TrimRight(u, "/") + "/FUZZ"
	}
	wl := strings.TrimSpace(in.Wordlist)
	if wl == "" {
		wl = "/opt/wordlists/common.txt"
	}
	threads := clamp(in.Threads, 40, 200)
	timeout := clamp(in.TimeoutMs, 600000, 1800000)
	out := "/tmp/ffuf-out.json"

	cmd := "rm -f " + out + "; ffuf -u " + quote(u) + " -w " + quote(wl)
	cmd += " -mc 200,204,301,302,307,401,403,500 -ac -t " + strconv.Itoa(threads)
	cmd += " -s -of json -o " + out
	if ext := strings.TrimSpace(in.Extensions); ext != "" {
		cmd += " -e " + quote(ext)
	}
	cmd += " >/dev/null 2>/tmp/ffuf.err || { echo FFUF_FAILED; tail -5 /tmp/ffuf.err; }\n"
	cmd += "python3 - " + quote(out) + " <<'PYEOF'\n" + ffufSummary + "\nPYEOF\n"

	res, err := runBash(ctx, cmd, timeout, tc)
	if err != nil {
		return res, err
	}
	head := actool.Text("目录爆破结果（302/403 也值得跟进）：\n\n")
	head.Content = append(head.Content, res.Content...)
	head.IsError = res.IsError
	return head, nil
}

// NewSQLMapScan 注入检测（batch 模式，只做检测不做拖库）。
func NewSQLMapScan() actool.CoreTool {
	return actool.Build(actool.Spec{
		Name: "sqlmap_scan",
		Description: "用 sqlmap 对单个 URL 做 SQL 注入检测（batch、smart 模式，默认只探测不拖库），" +
			"返回是否可注入、DBMS、注入类型与 payload 摘要。",
		Prompt: `参数：
- url: 目标 URL，含参数，例如 "https://example.com/item?id=1"
- data: 可选，POST body
- cookie: 可选，Cookie 头（需要登录态时）
- level: 可选，1-5，默认 2
- risk: 可选，1-3，默认 1
- timeout_ms: 可选，默认 900000

返回：是否注入成功、DBMS、注入类型、payload、当前库/用户（仅探测，不导出数据）。

注意：
1. risk>=2 会尝试更激进的语句，可能影响业务，任务约束为只读时保持 risk=1；
2. 不要加 --dump/--os-shell 之类参数；
3. 结论必须结合响应差异复核，WAF 拦截也会造成假阳性。`,
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"url":        map[string]any{"type": "string", "description": "含参数的完整 URL"},
				"data":       map[string]any{"type": "string", "description": "可选，POST body"},
				"cookie":     map[string]any{"type": "string", "description": "可选，Cookie 头"},
				"level":      map[string]any{"type": "integer", "description": "可选，1-5，默认 2"},
				"risk":       map[string]any{"type": "integer", "description": "可选，1-3，默认 1"},
				"timeout_ms": map[string]any{"type": "integer", "description": "可选，默认 900000"},
			},
			"required": []string{"url"},
		},
		ReadOnly:   func(json.RawMessage) bool { return false },
		Concurrent: func(json.RawMessage) bool { return false },
		Run:        runSQLMap,
	})
}

const sqlmapSummary = `
import re,sys,os
log="/tmp/sqlmap.log"
if not os.path.exists(log):
    print("NO_LOG"); sys.exit(0)
txt=open(log, encoding="utf-8", errors="replace").read()
def grab(pat):
    m=re.search(pat, txt, re.I)
    return m.group(1).strip() if m else ""
print("injectable=%s" % ("yes" if re.search(r"is vulnerable|injection point", txt, re.I) else "no"))
print("dbms=%s" % grab(r"back-end DBMS:\s*(.+)"))
print("types=%s" % ",".join(sorted(set(re.findall(r"Type:\s*([A-Za-z \-]+)", txt)))[:5]))
for line in txt.splitlines():
    if re.search(r"Parameter:|Payload:|Title:", line):
        print("- " + line.strip()[:160])
`

func runSQLMap(ctx context.Context, raw json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
	var in struct {
		URL       string `json:"url"`
		Data      string `json:"data"`
		Cookie    string `json:"cookie"`
		Level     int    `json:"level"`
		Risk      int    `json:"risk"`
		TimeoutMs int    `json:"timeout_ms"`
	}
	if err := json.Unmarshal(raw, &in); err != nil {
		return actool.Errorf("参数解析失败: " + err.Error()), nil
	}
	u := strings.TrimSpace(in.URL)
	if u == "" {
		return actool.Errorf("url 不能为空"), nil
	}
	level := clamp(in.Level, 2, 5)
	risk := clamp(in.Risk, 1, 2) // 上限 2：避免高风险写入型探测
	timeout := clamp(in.TimeoutMs, 900000, 1800000)

	cmd := "sqlmap -u " + quote(u) + " --batch --smart --level=" + strconv.Itoa(level) + " --risk=" + strconv.Itoa(risk)
	if d := strings.TrimSpace(in.Data); d != "" {
		cmd += " --data " + quote(d)
	}
	if c := strings.TrimSpace(in.Cookie); c != "" {
		cmd += " --cookie " + quote(c)
	}
	cmd += " --threads=2 --timeout=15 --retries=1 --flush-session"
	cmd += " >/tmp/sqlmap.log 2>&1 || { echo SQLMAP_FAILED; tail -5 /tmp/sqlmap.log; }\n"
	cmd += "python3 - <<'PYEOF'\n" + sqlmapSummary + "\nPYEOF\n"

	res, err := runBash(ctx, cmd, timeout, tc)
	if err != nil {
		return res, err
	}
	head := actool.Text("sqlmap 检测结果（只做探测，未导出数据）：\n\n")
	head.Content = append(head.Content, res.Content...)
	head.IsError = res.IsError
	return head, nil
}
