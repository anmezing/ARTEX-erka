---
name: mobile-scan
description: 拿到 APK/IPA 时调用。静态解包审计：危险配置、导出组件、deeplink、硬编码凭据、内网地址。
---

# 移动端静态审计

```
mobile_scan path=/w/app-release.apk
mobile_scan path=/w/App.ipa
```

用户把文件放进工作区后直接传路径，不需要指定平台（自动按扩展名判断）。

## 返回什么

**APK**

```
package=com.example.app   minSdk=… targetSdk=…
risk_flags=debuggable=true, allowBackup=true, cleartextTraffic=true
exported_components=…     ← activity/service/receiver/provider
deeplink_schemes=…        ← 越权/劫持高发点
hardcoded_secrets=…       ← 规则命中的 key/token（脱敏）
internal_urls=…           ← 内网地址、测试环境域名
```

**IPA**

```
bundle_id=… version=…
risk_flags=ATS allowArbitraryLoads=true
url_schemes=…
hardcoded_secrets=…  internal_urls=…  frameworks=…
```

## 怎么判断严重性

| 发现 | 判定 |
|---|---|
| `debuggable=true` | 高（正式包不该有） |
| `allowBackup=true` + 存敏感数据 | 中高（adb backup 可导出） |
| `cleartextTraffic=true` | 中（明文流量） |
| `exported=true` 且无权限保护 | 中-高（其它应用可调） |
| deeplink scheme 无校验 | 中-高（可被恶意 app 劫持参数） |
| ATS `allowArbitraryLoads` | 中 |
| 硬编码密钥 | 视密钥权限，**必须验证有效性** |

## 静态做不了什么

- Keychain / SharedPreferences 的实际内容（要真机 + frida / 越狱）
- 运行时 hook、证书固定绕过（frida）
- 内存中的 token、PKCE 残留（要动态）

这些要写进报告的 "Limitation" 段，不能假装测过。

## 报告里怎么写

移动端发现与 Web 分开成章（独立移动端章节），每条给：
- 文件/组件定位（如 `AndroidManifest.xml` exported activity 名）
- 为什么是问题（其它 app 可调用 / 数据可导出）
- 影响面（能拿到什么数据 / 能触发什么操作）
- 修复（去掉 exported、加 signature 权限、networkSecurityConfig、ATS 收紧）

