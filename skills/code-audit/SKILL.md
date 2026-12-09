---
name: code-audit
description: 拿到源码/仓库时调用。静态审计（semgrep）+ 硬编码凭据扫描（gitleaks）+ 依赖 CVE（sca_scan）三件套，覆盖源码级发现。
---

# 源码安全审计

白盒阶段有三件事要做，按顺序：

| 工具 | 覆盖什么 |
|---|---|
| `sast_scan`（semgrep） | 注入、SSRF、路径穿越、反序列化、加密误用、框架配置错误、访问控制缺失 |
| `secret_scan`（gitleaks） | 硬编码密码/密钥/令牌/私钥，可选扫 git 历史 |
| `sca_scan`（Dependency-Check） | 第三方组件已知 CVE + 修复版本 |

## 一、先跑什么

```bash
sast_scan     path=/w/repo  config=p/security-audit  severity=ERROR,WARNING
secret_scan   path=/w/repo  history=true
sca_scan      path=/w/repo
```

三者互不替代：semgrep 看不懂依赖版本，DC 看不懂业务逻辑，gitleaks 只认凭据模式。

## 二、semgrep 结果怎么用

1. **先按规则分组**，不要逐条看。规则集中出现说明某类问题系统性存在。
2. 高风险规则优先：`java.lang.security.*`（注入/XXE）、`*deserialization*`、`*ssrf*`、`*permit-all*`、`*path-traversal*`。
3. **每条命中必须回源码看语义**：
   - 注解类规则（如 `@PermitAll` 误用、`@Inner(false)`）要看**切面实现**才知道是否真的失效
   - 参数校验规则要看**是否在更上层有拦截**（网关、拦截器、AOP）
4. 规则命中但代码路径不可达 → 记 fact，不进 finding。

## 三、secret_scan 结果怎么用

1. **验证有效性**：拿到的 key/token 要去测试环境实际用一次（换 token、登录、调 API）。不能验证的写"待确认"。
2. 报告里**只写脱敏片段**（前 4 后 4），完整值不进报告。
3. 关注三类高危：
   - 生产环境的云 AK/SK、数据库密码
   - OAuth client_secret（尤其 secret == client_id 这种可猜的）
   - 私钥文件（`.pem`、`id_rsa`）
4. 密码哈希命中不等于可破解 —— 但如果是**统一初始口令**（大批账号使用同一个口令哈希），要当作高危：统计相同哈希的出现次数，用 `grep -o` + `sort | uniq -c` 数出来。

## 四、sca_scan 结果怎么用

见 `sca` skill：重点看 CVSS≥9 的组件、以及"该组件是否真的在运行时被加载"。

## 五、源码审计的独有价值（黑盒做不到的）

| 类型 | 例子 |
|---|---|
| 注解/配置语义错误 | `@PermitAll` 打在类上、`@Inner(false)` 关闭内部校验、XML 解析器未禁外部实体 |
| 权限模型缺陷 | 代码里检查的权限名在权限表里**根本不存在**（等于永远拒/永远放） |
| 数据面缺陷 | 迁移脚本里多个账号共享同一个密码哈希、测试环境灌了生产数据 |
| 加密误用 | 固定 IV、ECB 模式、自研加密、密钥硬编码 |
| 反序列化/XXE/SSRF 入口 | 黑盒很难触发，但代码里一眼能看出来 |

## 六、写 finding 的要求

源码类发现同样要有**可验证证据**：

- 文件:行号 + 代码片段（不长于 15 行）
- 为什么这是问题（语义解释，不是规则描述）
- 影响面（哪些接口/角色受影响）
- 修复建议要具体到代码层（改注解、加校验、换 API）

写不出影响面 → 只能作为"代码质量项"记录，不进 findings。

