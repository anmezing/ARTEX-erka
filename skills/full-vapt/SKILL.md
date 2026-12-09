---
name: full-vapt
description: 用户给出目标/仓库/移动端包/账号时调用。这是"一键 VAPT"总入口：按标准顺序跑完白盒 + 移动端 + 黑盒，最后汇总。
---

# 一键 VAPT 编排

用户不会记工具名，只给素材。你负责把素材翻译成工具调用。

## 一、先认输入

用户可能只发几行字，格式无所谓，认这些字段：

| 用户说的 | 对应字段 |
|---|---|
| 域名 / URL / IP:端口 | `targets` |
| 仓库地址 / 源码路径 | `repo` |
| APK / IPA 路径 | `mobile` |
| 账号密码 | `accounts` |
| 只读 / 不许改数据 / 速率多少 | `constraint` |

示例（用户粘这段填空就行）：

```
目标: https://app.example.com, https://api.example.com
仓库: https://github.com/example/backend
移动端: /w/app-release.ipa
账号: user1:Passw0rd, user2:Passw0rd
约束: 只读优先，禁止修改/删除数据，5 req/s，仅限上述资产
```

## 二、按这个顺序跑（缺的跳过，不要问）

```
1) 仓库 → repo_audit repo=<repo>          ← 一次出 SAST + 凭据 + 依赖 CVE
2) 移动端 → mobile_scan path=<mobile>     ← 包名/版本、ATS、文件共享、OAuth 会话、凭据、日志线索
3) 域名 → subdomain_enum domain=<根域名>   ← 只有根域名才做；纯 IP 跳过
4) 存活与指纹 → 对每个存活地址做 HTTP 探测，记录标题/技术栈/状态码
5) 广度扫描 → nuclei_scan（先 severity=critical,high）+ dir_brute（threads ≤ 20）
6) 有账号时：
   a. 登录拿 token/cookie（记录完整请求）
   b. 带上凭据遍历已发现接口：去掉 token、换低权账号、改 id、加/去参数 → 找未授权/越权
   c. 按 web-vapt-checklist 的 A/B/C/D/E 区逐项过一遍
7) 汇总
```

每一步的判定与误报处理遵循 `finding-verify`；业务面逐项检查遵循 `web-vapt-checklist`；源码/移动端分别遵循 `code-audit` / `mobile-scan`。

## 三、约束优先

- 用户写了"只读"：不做任何写操作，不做上传/删除/改密；命中需要写的动作先停下报告
- 用户写了速率：所有扫描工具按该速率配置（`rate_limit` / `threads`）
- 用户写了"仅限上述资产"：子域如果解析到范围外，只记录不动

## 四、汇总格式（固定）

```
## 一、做了什么
- 白盒：repo_audit（N 个文件 / SAST x 条 / 凭据 y 条 / 依赖 CVE z 条）
- 移动端：mobile_scan（包名、版本、风险配置 n 项）
- 黑盒：subdomain_enum（n 个）、nuclei_scan（命中 n）、dir_brute（命中 n）

## 二、发现（按严重度）
A1 [高危/CVSS x.x] 标题
   资产/接口：…
   证据：…（必须是可复现的请求 + 响应要点 + 数字）
   影响：…
   修复：…

## 三、未覆盖 / 需人工
- 动态移动端（Keychain/frida）
- 需要写操作的验证
- 范围外资产

## 四、产出
- 报告：python3 scripts/vapt_docx.py findings.json -o 报告.docx
- 对比表（复测时）：python3 scripts/findings_import.py --diff
```

## 五、别做的事

- 不要因为"没给账号"就跳过黑盒——无认证面本身就要测（A2 那类默认账号回落是最常见的高危）
- 不要把所有工具输出贴给用户，汇总只给结论与证据
- 不要一次问一堆问题；缺哪个字段就跳过对应环节，在"未覆盖"里说明

