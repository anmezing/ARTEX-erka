// Package sca exposes ARTEX 的软件组成分析（SCA）能力：在沙箱内调用
// OWASP Dependency-Check（镜像需带 `sca` 包装命令，见 Dockerfile.sandbox.sca），
// 把结果解析成紧凑摘要返回给 agent。
//
// 设计要点：
//   - 复用 toolguard.NewBash() 的底层执行器：自动继承沙箱隔离、内存/超时上限、
//     代理 env 与输出溢出保护，同时经过 guard/intercept 审批门禁，与 Bash 平级。
//   - 不把 CVE 直接转成 finding：SCA 是"组件风险"，口径与"链路可利用漏洞"不同，
//     由 agent 用 record_fact 记录，避免污染 findings 的归并与复测流程。
package sca

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/Autumn-27/artex/internal/toolguard"
	actool "github.com/Autumn-27/norma/tool"
)

// New returns the sca_scan tool.
func New() actool.CoreTool {
	return actool.Build(actool.Spec{
		Name: "sca_scan",
		Description: "软件组成分析（SCA）：对沙箱内的源码目录或构建产物运行 OWASP Dependency-Check，" +
			"返回依赖组件的已知漏洞（CVE / CVSS / 严重度 / 修复版本）摘要。白盒阶段使用，黑盒 URL 无法做 SCA。",
		Prompt: `参数：
- path: 沙箱内可访问的目录或制品路径，例如 /w/project、/w/target、/w/app.jar、/w/pom.xml
- project: 项目名，用于报告标题（可选，默认 "sca"）

行为：执行 ` + "`sca <path> <project> <out>`" + `（Dependency-Check 13，NVD 库离线内置），解析 JSON 后返回：
依赖总数、含漏洞组件数、严重度分布、最高 CVSS、CVSS>=9 的组件清单。

使用建议：
1. 只对源码/制品使用；拿不到代码时不要调用。
2. 结果是 CPE 指纹匹配，误报率高——组件名与 CVE 描述中的产品不一致、fat-jar 内打包的
   静态资源、同一 CVE 多 jar 重复计数，都是常见假阳性，报结论前必须复核。
3. 结论用 record_fact 记录（带 CVE 与修复版本），不要直接 record_finding。`,
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"path":    map[string]any{"type": "string", "description": "沙箱内的源码目录或制品路径"},
				"project": map[string]any{"type": "string", "description": "项目名，用于报告标题，可省略"},
				"timeout_ms": map[string]any{
					"type": "integer",
					"description": "可选。扫描超时（毫秒），默认 600000（10 分钟），最大 1800000",
				},
			},
			"required": []string{"path"},
		},
		ReadOnly:   func(json.RawMessage) bool { return false },
		Concurrent: func(json.RawMessage) bool { return false },
		Run:        run,
	})
}

type input struct {
	Path      string `json:"path"`
	Project   string `json:"project"`
	TimeoutMs int    `json:"timeout_ms"`
}

// summaryExpr 用 python3 解析 dependency-check JSON，输出紧凑摘要。
// 沙箱镜像自带 python3；这样避免在 Go 侧引入额外解析依赖。
const summaryExpr = `
import json,sys,glob,collections
p=glob.glob(sys.argv[1]+"/dependency-check-report.json")
if not p:
    print("NO_REPORT"); sys.exit(0)
d=json.load(open(p[0]))
ds=d.get("dependencies",[])
def sc(v):
    for k in ("cvssv3","cvssv2"):
        o=v.get(k) or {}
        if isinstance(o,dict) and o.get("baseScore"): return float(o["baseScore"])
    return 0.0
vs=[v for x in ds for v in (x.get("vulnerabilities") or [])]
comps={}
for x in ds:
    vv=x.get("vulnerabilities") or []
    if not vv: continue
    name=x.get("fileName") or x.get("filePath") or ""
    top=max(vv,key=sc)
    comps[name]=(len(vv),sc(top),top.get("name"))
sev=collections.Counter((v.get("severity") or "UNKNOWN").upper() for v in vs)
print("deps=%d vuln_components=%d vuln_entries=%d" % (len(ds),len(comps),len(vs)))
print("severity=" + json.dumps(dict(sev)))
if comps:
    print("max_cvss=%.1f" % max(c[1] for c in comps.values()))
rows=sorted(comps.items(), key=lambda kv:(-kv[1][1],-kv[1][0]))[:20]
print("top_components:")
for name,(n,s,cve) in rows:
    print("  %5.1f  x%-3d  %s  (%s)" % (s,n,name[:80],cve))
crit=[v for v in vs if sc(v)>=9.0]
print("cvss_ge_9=%d" % len(crit))
`

func run(ctx context.Context, raw json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
	var in input
	if err := json.Unmarshal(raw, &in); err != nil {
		return actool.Errorf("参数解析失败: " + err.Error()), nil
	}
	src := strings.TrimSpace(in.Path)
	if src == "" {
		return actool.Errorf("path 不能为空"), nil
	}
	proj := strings.TrimSpace(in.Project)
	if proj == "" {
		proj = "sca"
	}
	timeout := in.TimeoutMs
	if timeout <= 0 {
		timeout = 600000
	}
	if timeout > 1800000 {
		timeout = 1800000
	}

	// 在沙箱内执行；out 目录放在 $HOME 下（/w 在部分镜像里可能不可写）。
	// 摘要由 python3 解析 JSON 生成，避免把整包 JSON 灌回模型上下文。
	cmd := fmt.Sprintf(
		`OUT="${HOME}/sca-out"; mkdir -p "$OUT"; `+
			`sca %s %s "$OUT" >/dev/null 2>"$OUT/err.log"; rc=$?; `+
			`if [ $rc -ne 0 ]; then echo "SCA_FAILED rc=$rc"; tail -20 "$OUT/err.log"; exit $rc; fi; `+
			`python3 - "%s" <<'PYEOF'`+"\n%s\nPYEOF\n",
		shellQuote(src), shellQuote(proj), "$OUT", summaryExpr,
	)

	payload := map[string]any{"command": cmd, "timeout_ms": timeout}
	bashIn, _ := json.Marshal(payload)
	res, err := toolguard.NewBash().Call(ctx, bashIn, tc)
	if err != nil {
		return res, err
	}
	out := actool.Text("SCA 结果（Dependency-Check，NVD 离线库；误报率较高，结论需复核）：\n\n")
	out.Content = append(out.Content, res.Content...)
	out.IsError = res.IsError
	return out, nil
}

// shellQuote 把参数安全地包进单引号，避免路径里的空格/特殊字符注入。
func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}
