package vapttools

import (
	"context"
	"encoding/json"
	"strings"

	actool "github.com/Autumn-27/norma/tool"
)

// NewMobileScan 移动端静态审计（APK / IPA）。
func NewMobileScan() actool.CoreTool {
	return actool.Build(actool.Spec{
		Name: "mobile_scan",
		Description: "对 APK / IPA 做静态安全审计：解包、读配置清单、检查危险配置（debuggable、allowBackup、" +
			"明文流量、ATS 例外、文件共享、OAuth 会话、导出组件）、搜硬编码凭据与调试日志线索，返回结构化结果。",
		Prompt: `参数：
- path: 沙箱内的 .apk / .ipa / .app 路径，如 /w/app-release.apk
- platform: 可选，auto（按扩展名判断）/ apk / ipa

返回：
- 包名、版本
- 危险配置（APK: debuggable / allowBackup / usesCleartextTraffic / exported 组件 / deeplink；
  IPA: ATS 例外、UIFileSharingEnabled、非临时性 OAuth 会话、URL schemes）
- 硬编码凭据命中（脱敏）
- 凭据相关日志线索（access_token / authorization_code / code_verifier 等字符串）
- 内网地址与测试域名

使用建议：
1. 先看危险配置，再看凭据；
2. exported 组件、deeplink scheme、UIFileSharingEnabled 是移动端数据泄露的高发点；
3. 日志线索只能说明"可能记录"，要标"需动态验证"，不能直接当泄露结论；
4. 动态分析（Keychain 实际内容、frida hook、证书固定绕过）不在本工具范围，写进 Limitation。`,
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"path":       map[string]any{"type": "string", "description": "APK/IPA 路径"},
				"platform":   map[string]any{"type": "string", "description": "可选，auto/apk/ipa"},
				"timeout_ms": map[string]any{"type": "integer", "description": "可选，默认 900000"},
			},
			"required": []string{"path"},
		},
		ReadOnly:   func(json.RawMessage) bool { return true },
		Concurrent: func(json.RawMessage) bool { return false },
		Run:        runMobileScan,
	})
}

const mobileScanPy = `
import os, sys, re, json, zipfile, subprocess, glob, plistlib

target, plat = sys.argv[1], sys.argv[2]
if plat == "auto":
    plat = "apk" if target.lower().endswith(".apk") else ("ipa" if target.lower().endswith(".ipa") else "unknown")

print("platform=%s size=%.1fMB" % (plat, os.path.getsize(target)/1024/1024))
work = "/tmp/mobile-scan"
subprocess.run(["rm","-rf",work]); os.makedirs(work, exist_ok=True)

SECRET_PAT = re.compile(r"(?i)(api[_-]?key|secret|client[_-]?secret|token|password|passwd|access[_-]?key|private[_-]?key|encrypt[_-]?key|decrypt[_-]?key|aes[_-]?key)\s*[:=]\s*['\"]([^'\"]{8,80})['\"]")
CRED_LOG_PAT = re.compile(r"(?i)(access_token|authorization_code|code_verifier|refresh_token|password).{0,40}(log|print|NSLog|trace|debug)", re.S)
INTERNAL_PAT = re.compile(r"(?i)(https?://(?:10\.|127\.|172\.(?:1[6-9]|2\d|3[01])\.|192\.168\.)[^\s\"'<>]+|https?://[a-z0-9.-]+\.(?:internal|local|corp|uat|dev)[^\s\"'<>]*)")

def scan_text(text, label):
    hits = []
    for m in SECRET_PAT.finditer(text):
        v = m.group(2)
        hits.append((m.group(1), label, (v[:4] + "…" + v[-4:]) if len(v) > 10 else "***"))
    return hits[:20]

def grep_dir(root, exts=None, limit_bytes=6*1024*1024):
    out, internal, loghits = [], set(), []
    for dp, _, fs in os.walk(root):
        for fn in fs:
            if exts and not fn.lower().endswith(tuple(exts)):
                continue
            p = os.path.join(dp, fn)
            try:
                if os.path.getsize(p) > limit_bytes:
                    continue
                t = open(p, encoding="utf-8", errors="replace").read()
            except Exception:
                continue
            out += scan_text(t, os.path.relpath(p, root))
            if CRED_LOG_PAT.search(t):
                loghits.append(os.path.relpath(p, root))
            for m in INTERNAL_PAT.finditer(t):
                internal.add(m.group(1))
    return out, sorted(internal)[:20], loghits[:10]

if plat == "apk":
    dec = os.path.join(work, "apk")
    r = subprocess.run(["apktool","d","-f","-o",dec,target], capture_output=True, text=True)
    if not os.path.isdir(dec):
        print("decode=failed"); print((r.stderr or "")[-400:]); sys.exit(0)
    print("decode=ok")
    man = os.path.join(dec, "AndroidManifest.xml")
    mt = open(man, encoding="utf-8", errors="replace").read() if os.path.exists(man) else ""
    pkg = re.search(r'package="([^"]+)"', mt)
    print("package=%s" % (pkg.group(1) if pkg else "?"))
    m1 = re.search(r'minSdkVersion="(\d+)"', mt); m2 = re.search(r'targetSdkVersion="(\d+)"', mt)
    print("minSdk=%s targetSdk=%s" % (m1.group(1) if m1 else "?", m2.group(1) if m2 else "?"))
    flags = []
    if re.search(r'android:debuggable="true"', mt): flags.append("debuggable=true")
    if re.search(r'android:allowBackup="true"', mt): flags.append("allowBackup=true")
    if re.search(r'android:usesCleartextTraffic="true"', mt): flags.append("cleartextTraffic=true")
    if "networkSecurityConfig" not in mt: flags.append("no networkSecurityConfig")
    print("risk_flags=" + (", ".join(flags) if flags else "none"))
    exported = re.findall(r'<(activity|service|receiver|provider)[^>]*android:exported="true"[^>]*android:name="([^"]+)"', mt)
    print("exported_components=%d" % len(exported))
    for kind, name in exported[:15]:
        print("  - %s %s" % (kind, name))
    schemes = sorted(set(re.findall(r'<data android:scheme="([^"]+)"', mt)))
    if schemes: print("deeplink_schemes=" + ",".join(schemes[:10]))
    hits, internal, loghits = grep_dir(dec, exts=[".xml",".json",".smali",".properties",".txt",".js",".plist"])
    print("hardcoded_secrets=%d" % len(hits))
    for k, f, v in hits[:12]:
        print("  - %s | %s | %s" % (k, f, v))
    print("credential_logging_hints=%d" % len(loghits))
    for h in loghits:
        print("  - " + h)
    print("internal_urls=%d" % len(internal))
    for u in internal[:10]:
        print("  - " + u)

elif plat == "ipa":
    dec = os.path.join(work, "ipa")
    with zipfile.ZipFile(target) as z:
        z.extractall(dec)
    apps = glob.glob(os.path.join(dec, "Payload", "*.app"))
    app = apps[0] if apps else dec
    info = os.path.join(app, "Info.plist")
    d = {}
    if os.path.exists(info):
        try:
            d = plistlib.load(open(info, "rb"))
        except Exception:
            d = {}
        print("bundle_id=%s" % d.get("CFBundleIdentifier", "?"))
        print("version=%s build=%s" % (d.get("CFBundleShortVersionString", "?"), d.get("CFBundleVersion", "?")))
        flags = []
        ats = d.get("NSAppTransportSecurity") or {}
        if ats.get("NSAllowsArbitraryLoads"): flags.append("ATS allowArbitraryLoads=true")
        if ats.get("NSAllowsArbitraryLoadsInWebContent"): flags.append("ATS allowsArbitraryLoadsInWebContent")
        exc = ats.get("NSExceptionDomains") or {}
        insecure_domains = []
        for dom, cfg in (exc.items() if isinstance(exc, dict) else []):
            if isinstance(cfg, dict) and (
               cfg.get("NSExceptionAllowsInsecureHTTPLoads") or cfg.get("NSThirdPartyExceptionAllowsInsecureHTTPLoads")
               or cfg.get("NSExceptionRequiresForwardSecrecy") is False):
                insecure_domains.append(dom)
        if insecure_domains:
            flags.append("ATS 例外允许明文/降级 TLS: " + ",".join(insecure_domains[:5]))
        if d.get("UIFileSharingEnabled"): flags.append("UIFileSharingEnabled=true (Documents 可被 iTunes/Finder 导出)")
        if d.get("UISupportsDocumentBrowser"): flags.append("UISupportsDocumentBrowser=true")
        print("risk_flags=" + (", ".join(flags) if flags else "none"))
        schemes = []
        for t in (d.get("CFBundleURLTypes") or []):
            schemes += t.get("CFBundleURLSchemes") or []
        if schemes: print("url_schemes=" + ",".join(sorted(set(schemes))[:12]))
    else:
        print("Info.plist=missing")
    binp = [p for p in glob.glob(os.path.join(app, "*")) if os.path.isfile(p) and os.access(p, os.X_OK)]
    hits, internal, loghits = grep_dir(app, exts=[".plist",".json",".strings",".js",".html"])
    raw_all = ""
    for bp in binp[:3]:
        try:
            raw_all += subprocess.run(["strings","-n","6",bp], capture_output=True, text=True, timeout=180).stdout
        except Exception:
            pass
    if raw_all:
        hits += scan_text(raw_all, os.path.basename(binp[0]))
        for m in INTERNAL_PAT.finditer(raw_all):
            internal.append(m.group(1))
        if "prefersEphemeralWebBrowserSession" in raw_all:
            print("oauth_session_hint=ASWebAuthenticationSession 出现在二进制中，需确认 prefersEphemeralWebBrowserSession 取值")
        log_strings = [l for l in raw_all.splitlines() if CRED_LOG_PAT.search(l)][:8]
        if log_strings:
            loghits += ["<binary> " + l.strip()[:100] for l in log_strings]
    print("hardcoded_secrets=%d" % len(hits))
    for k, f, v in hits[:12]:
        print("  - %s | %s | %s" % (k, f, v))
    print("credential_logging_hints=%d" % len(set(loghits)))
    for h in sorted(set(loghits))[:10]:
        print("  - " + h)
    print("internal_urls=%d" % len(set(internal)))
    for u in sorted(set(internal))[:10]:
        print("  - " + u)
    fw = glob.glob(os.path.join(app, "Frameworks", "*.framework"))
    print("frameworks=%d" % len(fw))
else:
    print("unknown_platform")
`

func runMobileScan(ctx context.Context, raw json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
	var in struct {
		Path      string `json:"path"`
		Platform  string `json:"platform"`
		TimeoutMs int    `json:"timeout_ms"`
	}
	if err := json.Unmarshal(raw, &in); err != nil {
		return actool.Errorf("参数解析失败: " + err.Error()), nil
	}
	p := strings.TrimSpace(in.Path)
	if p == "" {
		return actool.Errorf("path 不能为空"), nil
	}
	plat := strings.TrimSpace(in.Platform)
	if plat == "" {
		plat = "auto"
	}
	timeout := clamp(in.TimeoutMs, 900000, 1800000)

	cmd := "export HOME=/tmp\npython3 - " + quote(p) + " " + quote(plat) + " <<'PYEOF'\n" + mobileScanPy + "\nPYEOF\n"
	res, err := runBash(ctx, cmd, timeout, tc)
	if err != nil {
		return res, err
	}
	head := actool.Text("移动端静态审计结果（动态分析需真机 + frida）：\n\n")
	head.Content = append(head.Content, res.Content...)
	head.IsError = res.IsError
	return head, nil
}
