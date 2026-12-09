---
name: repo-audit
description: 白盒阶段入口。用户给出 git 仓库地址或源码路径时，用 repo_audit 一次跑完 SAST + 密钥 + 依赖 CVE。
---

# 一键源码审计

**不要手工依次调 sast_scan / secret_scan / sca_scan**，直接用 `repo_audit`，它内部把四步合起来了。

## 调用

```
repo_audit repo=https://github.com/org/project
repo_audit repo=https://gitlab.example.com/team/app branch=release/1.2
repo_audit repo=/w/uploaded-src            # 用户已把代码放进工作区
```

| 参数 | 说明 |
|---|---|
| `repo` | git URL（https / git@）或沙箱内路径 |
| `branch` | 分支/标签，默认默认分支 |
| `use_proxy` | GitHub 走 gh-proxy 加速，默认 true（国内必开） |
| `skip_sca` | 仓库特别大时跳过依赖扫描（DC 较慢） |

## 返回什么

```
source_files=…            代码文件数
sast_findings=… by_severity={…}    semgrep 命中（按严重度）
  [SAST] ERROR rule.id path:line
secrets=… by_rule={…}      gitleaks 命中（含 git 历史）
  [SECRET] rule file:line
dependencies=… vuln_entries=… cvss_ge_9=…   依赖 CVE
  [SCA] 9.8 CVE-xxxx
```

## 拿到结果之后做什么

1. **先看汇总判断重点**，不要把全部条目读进上下文。
2. SAST 命中逐条回源码看语义：
   - 注解类（`@PermitAll`、`@Inner(false)`）要读切面实现，才知道是否真的失效
   - 参数校验类要看更上层有没有拦截器兜底
3. 密钥命中**必须验证有效性**：能不能换 token / 登录 / 调 API。不能验证写"待确认"。
4. 依赖 CVE 要确认"组件是否真的在运行时被加载"（未使用的传递依赖是常见误报）。
5. 结论按 A1..An 编号，用 `record_fact` 记录（文件:行 + 定性），确认可利用再 `record_finding`。

## 注意

- 仓库很大（>2GB）时先 `skip_sca=true`，先出 SAST 结果
- 私有仓库需要凭据：让用户把代码放进 `/w/` 再传路径，或提供带 token 的 URL
- clone 下来的是浅克隆（depth 50），gitleaks 能扫到最近历史；需要完整历史时让用户提供裸仓库

