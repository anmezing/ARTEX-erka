---
name: web-vapt-checklist
description: Web 应用 VAPT 期间调用。把渗透测试中高频出现的"逻辑/配置类"缺陷逐项过一遍，避免只做扫描不做业务面判断。
---

# Web VAPT 高频缺陷清单（按这条打）

这些不是扫描器能出的东西，是**看得懂业务 + 试边界**才能出的。每一项都给出具体动作。

## A. 无认证 / 认证边界

| 检查 | 怎么做 |
|---|---|
| **不带任何凭据访问管理接口** | 对已发现的 `/api/admin/*`、`/api/**` 逐个去掉 Authorization / Cookie / Token 重发。记录返回 200 的 |
| **不带必填参数访问** | 去掉路径里的 `{id}`、query 里的必填参数，看是否**回落到默认对象**（返回第一个用户、默认租户、默认参数集）。这类"缺参回落"是高频真漏洞 |
| **只带 client_credentials token** | OAuth 系统里 client_credentials token 通常**不绑定用户**，用它访问业务接口，看是否被当成合法用户 |
| **空 / 伪造 token** | `Authorization: Bearer `（空）、随机串、过期 token，看错误处理是否泄露信息或直接放行 |

## B. 授权 / 越权

| 检查 | 怎么做 |
|---|---|
| **前端隐藏 ≠ 后端校验** | 对比不同角色的**菜单可见性**，然后**直接调那些菜单背后的 API**。只在前端隐藏菜单、后端不校验，是最高频的高危（CVSS 常在 8+） |
| **同一接口换角色** | 用不同权限等级账号请求同一接口，对比响应与状态码 |
| **字段级脱敏缺失** | 列表接口逐字段检查敏感字段是否"该遮的遮了"。特别注意**同一响应里部分字段遮、部分没遮** |
| **配置类接口（role / param / client / tenant）** | 这些"配置表"接口经常只校验"登录"不校验"权限"。逐个用低权账号访问 |
| **路径共用 + 参数分流** | 同一路径由不同 query 参数路由到不同 handler（Spring `params="x"`），**加参数/去参数**分别请求，看是否绕过权限注解 |
| **ID 遍历** | 把响应里的 id 换成相邻值，对比是否返回他人数据 |

## C. 配置与响应头

| 检查 | 怎么做 |
|---|---|
| **Spring Boot Actuator 是否暴露** | 试 `/actuator`、`/actuator/env`、`/actuator/heapdump`、`/actuator/mappings`、`/actuator/health`。**未认证可读 env/heapdump 直接是高危**（heapdump 里常含凭据）。有人扫出过 CVSS 8+ |
| **CSP 是否真的有效** | 不只看"有没有 CSP"，看内容：`*`、`unsafe-inline`、`unsafe-eval`、无效关键字（`unsafe-dynamic`）、`frame-ancestors *` |
| **CORS 是否通配** | 带 `Origin: https://evil.com` 请求，看是否回 `Access-Control-Allow-Origin: *` 或直接反射 Origin，并检查是否同时 `Allow-Credentials: true` |
| **Cookie 属性** | 登录后抓响应头，检查 `HttpOnly` / `Secure` / `SameSite` |
| **信息泄露头** | `Server`、`X-Powered-By`、`X-*` 自定义头里是否带内部主机名、内网 IP、版本号 |
| **详细错误信息** | 触发 500（畸形 JSON、超长参数、非法类型），看是否回显 Java 类名、堆栈、Spring 配置、编译参数；同时**在 JS bundle 里搜内网 IP、Jenkins/构建路径** |
| **错误页** | 4xx/5xx 是否回显 SQL、内部路径、框架版本 |

## D. 跳转与回调

| 检查 | 怎么做 |
|---|---|
| **开放重定向** | 所有带 `redirect_url` / `returnUrl` / `next` / `callback` 的接口，填外部域名看是否 302 过去。特别注意**登出、SSO 回调**这类"看起来安全"的路由 |
| **OAuth 回调校验** | `redirect_uri` 是否严格匹配注册值（试 `//evil.com`、`@evil.com`、子路径、URL 编码） |

## E. 凭据与数据在 URL 里

| 检查 | 怎么做 |
|---|---|
| **登录用 GET 传凭据** | 看登录请求：是否 `/token?username=&password=` 这种 query 形式（而不是 POST body）。**看前端 JS 是怎么发的**，别只看接口文档 |
| **token 出现在 URL** | 注意图片、附件、导出下载的 URL：是否带 `?token=xxx`。浏览记录、Referer、日志都会泄露 |
| **URL 里的其它敏感参数** | 手机号、身份证、会话 id 出现在 query |

## F. 凭据与密钥

| 检查 | 怎么做 |
|---|---|
| **响应里出现 secret / key / password** | 遍历配置类接口，搜响应体里的 `secret`、`password`、`token`、`key`、`private` |
| **secret 与 id 相同或可猜** | 检查是否 `secret == id` 或遵循可猜规则（`app:app`）。**猜中要实际去换 token 验证** |
| **默认租户/默认账号凭据** | 参数表、初始化 SQL、文档里残留的默认管理员口令 |

## G. 记录要求（重要）

每条发现必须带**可验证的数字**：响应条数、字段数、比例、状态码分布、去重后计数、跨角色对比结果。写不出数字 → 降级为 fact。

## H. 复测阶段（Final Report）

第二次进现场时：

1. 逐条按原 PoC 复现，记录**修复前后对比**（状态码、响应字段、是否 403/401/404）
2. 状态只能是：`Closed`（修复验证通过）、`Open`（仍存在）、`False Positive`（复测后判定误报）
3. 判定 False Positive 要写清**为什么当初误报**（常见：缺参回落、缓存、软 404、时序）
4. 报告中 Status 列必须与复测证据一致

## I. 做不了的（需要另想办法）

- 源码注解审计（`@PermitAll`、`@Inner(false)`、XML 解析器配置）→ `sast_scan`（semgrep）
- 硬编码凭据 / 迁移脚本里的统一口令 → `secret_scan`（gitleaks）
- 依赖组件 CVE → `sca_scan`
- 移动端本地存储（Keychain / plist / PKCE 残留）→ 需要 IPA/APK + frida

