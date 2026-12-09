---
name: sca
description: 对源码目录或构建产物做软件组成分析（SCA），输出依赖组件的已知漏洞（CVE/CVSS）与修复版本。适合白盒阶段、拿到源码或制品后调用。
---

# SCA（Software Composition Analysis）

用 `sca` 命令对**源码目录或构建产物**做依赖漏洞扫描，引擎是 OWASP Dependency-Check（NVD 库离线内置）。

## 什么时候用

- 你拿到了项目源码、`pom.xml` / `package-lock.json` / `requirements.txt` / `go.sum`、`*.jar` / `*.war` / `*.ear`
- 或沙箱里能访问到这些文件（例如用户上传、`/w` 下的工作区）
- **黑盒渗透不能直接做 SCA**：扫 URL 拿不到依赖清单

## 命令

```bash
# 基本用法：scan 目录，输出到默认目录 /w/sca-out
sca /w/project

# 指定项目名与输出目录
sca /w/project my-project /w/sca-out
```

产物：
- `/w/sca-out/dependency-check-report.json`（结构化，按它做统计）
- `/w/sca-out/dependency-check-report.html`（可交付附件）

## 怎么用结果

1. 先看统计：`dependencies` 总数、含 `vulnerabilities` 的组件数、`severity` 分布、最高 `cvssv3.baseScore`。
2. 按 **CVSS ≥ 9.0** 优先列清单，给出：组件、当前版本、CVE、修复版本（`versionEndExcluding`）。
3. 用 `record_fact` 记录结论（不要直接 `record_finding`，SCA 与"链路可利用漏洞"口径不同）。
4. 报告里作为独立章节：组件 / CVE / CVSS / 修复建议。

## 误报必须复核（重要）

Dependency-Check 靠 CPE 指纹匹配，误报率高。以下情况**不能直接当高危结论**：

- 组件名与 CVE 描述里的产品不一致
  例：`reactor-netty` 被匹配到 **Envoy** 的 CVE-2019-9901 / 18801 / 18802 → 假阳性
- fat-jar 里打包的第三方静态资源被当成独立组件
  例：`knife4j-openapi3-ui` 里的 `axios.min.js`、`main.js`
- 同一 CVE 在多个 jar 中重复计数
- 版本区间判定未命中（`versionEndExcluding` 与实际版本比对）

复核结论只有三种：**确认（真实现）**、**不适用（未运行/不可触达）**、**待确认**。只有"确认"才写进报告的高危项。

## 注意

- 首次运行会复用镜像内 `/opt/dependency-check/data`（已含 NVD 缓存）；如需更新库，联网跑
  `dependency-check.sh --update --nvdApiKey "$(cat /opt/dependency-check/api-key.txt)"`（耗时较长，别在任务主流程里做）。
- 扫描大仓库时限制范围（`--scan` 指向具体模块目录），避免拖垮任务时间预算。
- 输出目录放在 `/w` 下，任务结束随工作区留存，便于报告引用。

