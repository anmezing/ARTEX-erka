#!/bin/sh
# 构建带 SCA（OWASP Dependency-Check）的 ARTEX 沙箱镜像。
#
# 用法：
#   ./build-sandbox-sca.sh                 # 默认镜像标签 artex-sandbox-sca:1.0
#   ./build-sandbox-sca.sh my/sandbox:v2   # 自定义标签
#   DC_URL=https://mirror/...zip ./build-sandbox-sca.sh   # 指定 Dependency-Check 下载源（国内加速）
#
# 说明：
#   - 镜像里只有 Dependency-Check 程序（约 50MB），不含 NVD 漏洞库。
#   - NVD 库在沙箱首次执行 sca 时自动下载到 ARTEX_SCA_DATA_DIR（默认 <ARTEX_HOST_DATA_DIR>/sca-data），
#     之后跨任务复用。建议在 .env 里填 NVD_API_KEY 加速（https://nvd.nist.gov/developers/request-an-api-key）。
set -eu

TAG="${1:-artex-sandbox-sca:1.0}"
cd "$(dirname "$0")"

echo "== 构建沙箱 SCA 镜像: $TAG =="
docker build -f Dockerfile.sandbox.sca -t "$TAG" ${DC_URL:+--build-arg DC_URL="$DC_URL"} .

echo
echo "== 完成 =="
echo "1) 确认 .env 中：ARTEX_SANDBOX_IMAGE=$TAG"
echo "2) 填写 NVD_API_KEY（可留空，只是首次下载慢）"
echo "3) docker compose up -d artex"
echo
echo "首次让 agent 执行 sca_scan 时，沙箱会自动初始化 NVD 库（10~30 分钟），之后复用。"
