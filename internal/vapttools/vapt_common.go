// Package vapttools 把常见渗透工具包装成 ARTEX 内置工具。
//
// 设计原则（与 internal/sca 一致）：
//   - 复用 toolguard.NewBash() 的底层执行器：继承沙箱隔离、内存/超时上限、代理 env，
//     并且和 Bash 一样经过 guard/intercept 审批门禁，不绕过安全边界。
//   - 工具产出用沙箱内的 python3 解析成紧凑摘要，避免把大段原始输出灌进模型上下文。
//   - 工具只负责"跑起来 + 结构化结果"，判断与串联交给 agent。
package vapttools

import (
	"context"
	"encoding/json"
	"strings"

	"github.com/Autumn-27/artex/internal/toolguard"
	actool "github.com/Autumn-27/norma/tool"
)

// runBash 执行命令并把输出包成工具结果。
func runBash(ctx context.Context, cmd string, timeoutMs int, tc *actool.ToolContext) (actool.Result, error) {
	payload := map[string]any{"command": cmd}
	if timeoutMs > 0 {
		payload["timeout_ms"] = timeoutMs
	}
	in, _ := json.Marshal(payload)
	return toolguard.NewBash().Call(ctx, in, tc)
}

// quote 单引号转义，避免参数注入。
func quote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func clamp(v, def, max int) int {
	if v <= 0 {
		return def
	}
	if v > max {
		return max
	}
	return v
}
