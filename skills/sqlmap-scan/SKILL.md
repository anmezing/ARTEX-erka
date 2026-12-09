---
name: sqlmap-scan
description: 发现疑似注入点、需要确认 SQL 注入时调用。工具只做检测不做拖库。
---

# SQL 注入检测

调 `sqlmap_scan` 工具（batch + smart 模式，限制 risk/level，不导出数据）。

## 什么时候用

- 参数进入 SQL 查询的迹象：报错里有 SQL 关键字、`id=1 and 1=1` 与 `1=2` 响应不同、时间盲注可疑
- 有 POST body / JSON 参数、Cookie 参数时也可以测

**不要用**：只要"扫一遍"就无脑跑；先手工确认有参数交互，再用它确认。

## 参数

| 参数 | 建议 |
|---|---|
| `url` | 必须含参数，如 `https://x/item?id=1` |
| `data` | POST body（表单格式） |
| `cookie` | 需要登录态时给 |
| `level` | 默认 2；查头/Cookie 注入时给 3 |
| `risk` | **保持 1**；只有在沙箱/测试环境且任务允许时才给 2（会尝试更激进的语句） |

## 结果怎么读

- `injectable=yes` + `dbms=...`：确认存在，记录注入类型（布尔/时间/报错/UNION）
- 只有 payload 没有 dbms：可能被 WAF 干扰，**换编码/绕过后重测**再下结论
- `injectable=no` 不等于没有注入：可能被过滤、可能需要特定参数、可能是二次注入

## 红线

- 不要加 `--dump`、`--os-shell`、`--sql-shell`、`--file-write` 之类参数
- 涉及写操作/提权的验证，先停下来走审批
- 拖库类证据需求，用最小 PoC（如 `select 1`、版本号）证明即可，不搬业务数据
