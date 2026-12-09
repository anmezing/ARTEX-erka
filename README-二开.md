# ARTEX 二开说明（用于开源）

## 一、这个二开做了什么

在 [RuoJi6/ARTEX](https://github.com/RuoJi6/ARTEX) 基础上，把"能打"扩成"能交付"，共四块：

### 1. 9 个内置工具（Go 二开，出现在工具列表里）

| 工具 | 作用 | 底层 |
|---|---|---|
| `repo_audit` | **一键源码审计**：clone + SAST + 凭据 + 依赖 CVE | semgrep + gitleaks + Dependency-Check |
| `sast_scan` | 源码静态分析 | semgrep 1.188.0（2159 官方规则 + 9 条自定义） |
| `secret_scan` | 硬编码凭据（可扫 git 历史） | gitleaks 8.21.2 |
| `sca_scan` | 依赖组件 CVE | Dependency-Check 13.0.0（NVD 库挂载卷） |
| `mobile_scan` | APK/IPA 静态审计 | apktool 2.10.0 + strings + plist 解析 |
| `nuclei_scan` | 模板化漏洞检测 | nuclei 3.3.9（14711 模板） |
| `subdomain_enum` | 被动子域枚举 | subfinder 2.6.7 |
| `dir_brute` | 目录爆破（含软 404 校准） | ffuf 2.1.0 + SecLists |
| `sqlmap_scan` | SQL 注入检测（不拖库） | sqlmap 1.10.12 |

### 2. 一键发起页（前端二开）

`/function/quickstart` —— 左侧菜单「一键 VAPT」。

填目标 / 仓库 / APK-IPA / 账号 / 约束 → 直接生成任务，不用记工具名。
底层把素材翻译成 `goal` + `description`，交给 `full-vapt` skill 编排。

### 3. 14 个 skills（agent 行为约定）

方法论类：`full-vapt`（总编排）、`web-vapt-checklist`（业务面逐项检查）、`finding-verify`（写 finding 前强制复核）
工具类：`repo-audit`、`code-audit`、`mobile-scan`、`sca`、`nuclei-scan`、`dir-brute`、`subdomain-enum`、`sqlmap-scan`

### 4. 5 个脚本

| 脚本 | 用途 |
|---|---|
| `scripts/vapt_docx.py` | findings → 咨询风格 DOCX（`--round final` 出复测版） |
| `scripts/vapt_report.py` | findings → Markdown（CVSS/OWASP/CWE 自动映射） |
| `scripts/findings_import.py` | 导入上轮 findings、写回复测状态、Initial vs Final 对比表 |
| `scripts/asset_diff.py` | 资产快照对比 |
| `scripts/update-tools.sh` | 工具版本管理 |

### 5. 9 条自定义 semgrep 规则（官方没有的）

`semgrep-rules-custom.yaml`，打进镜像 `/opt/semgrep-rules/artex-custom/`：

| 规则 | 覆盖的问题 |
|---|---|
| `mybatis.order-by-injection` | MyBatis `${}` 拼进 ORDER BY |
| `mybatis.dollar-substitution` | MyBatis `${}` 通用替换 |
| `dockerfile.run-as-root` | Dockerfile 无 USER |
| `crypto.sm4-cbc-ecb` / `crypto.aes-ecb` | 弱加密模式 |
| `js.hardcoded-crypto-key` | 前端硬编码 AES/SM4 密钥 |
| `pom.plaintext-password` | pom.xml 明文密码 |
| `ios.ats-insecure-exception` | iOS ATS 例外 |
| `ios.file-sharing-enabled` | UIFileSharingEnabled |
| `ios.non-ephemeral-oauth-session` | OAuth 会话 cookie 残留 |
| `logging.credential-log` | 凭据打进日志 |

## 二、怎么部署

```bash
git clone <this-repo> ARTEX && cd ARTEX
./deploy.sh          # 三个问题：模型 / NVD key / 端口
```

构建时基础镜像走 `docker.1ms.run`，工具链走 `gh-proxy.com` + 清华 pypi + 阿里 Maven。
没有 buildx 的环境会自动用 `DOCKER_BUILDKIT=0`。

## 三、开源前已做的清理

| 项 | 处理 |
|---|---|
| 含真实密码的 `.env.backup.*` | 已删除 |
| `*.bak` / `*.patch` / `scripts/snapshots/` | 已删除 + 加入 `.gitignore` |
| skills 与页面里的客户信息（真实客户名、测试账号、内网 IP） | 已脱敏为 `app.example.com` / `user1:Passw0rd` / `192.168.1.10` |
| git 历史里的凭据 | 已检查（`git log -S` 无命中） |

**开源前你还要做**：

```bash
# 1) 再扫一遍自己加的代码（用刚做的工具）
./scripts/update-tools.sh list
docker run --rm -v $(pwd):/src artex-sandbox-sca:1.0 \
  sh -c 'export HOME=/tmp; gitleaks detect --source /src --no-git --report-format json --report-path /tmp/g.json; cat /tmp/g.json | head -40'

# 2) 确认 .env.example 里没有真实值
grep -E '^(POSTGRES_PASSWORD|NVD_API_KEY|OPENAI_API_KEY|ANTHROPIC_API_KEY)=' .env.example

# 3) 如果之前 commit 过敏感内容，用 git filter-repo 清洗历史（不是只删文件）
```

## 四、许可证

上游是 **AGPL-3.0**（fork 自 Autumn-27/ARTEX，ChainReactors 维护）。
二开代码沿用 AGPL-3.0——**通过网络提供服务也必须公开源码**。

## 五、已知边界（别在 README 里吹过头）

| 边界 | 说明 |
|---|---|
| 移动端动态分析 | Keychain 实际内容、frida hook、证书固定绕过：需要真机/越狱，未做 |
| 业务逻辑深度 | 依赖 agent 理解与时间预算，有账号才出得来 |
| CVSS 精确校准 | 工具给等级，向量需人工/agent 按影响面校准 |
| 合规映射 | OWASP/CWE 自动，等保/ISO 需人工 |
| 报告格式 | 对齐咨询公司结构，但措辞质量仍需人过一遍 |

## 六、验证过的东西（可以写进 README 的实测数据）

| 测试 | 结果 |
|---|---|
| DVWA 端到端 | 169 个 PHP 文件 → 90 条发现（含 `tainted-exec` 污点分析） |
| 规则样例测试 | 13 处命中、零误报 |
| ffuf 软 404 校准 | 对返回全 200 的站点做自动校准，过滤掉批量假命中 |
| SCA | 对样例项目跑通，产出依赖 / 组件×CVE 明细与 CVSS 分级 |
