#!/bin/sh
# ARTeX 一键部署
#
#   ./deploy.sh              # 首次：调配置向导 → 构建 → 启动
#   ./deploy.sh --no-build   # 只启动（镜像已存在）
#   ./deploy.sh --pull       # 先拉官方基础镜像再构建
#
# 配置只需要 3 个答案（./setup.sh 会问），其余全部自动：
#   1) 用哪个模型（DeepSeek 默认，Key 可以留空稍后网页填）
#   2) NVD API Key（可留空）
#   3) 控制台端口（默认 8787）
set -eu

cd "$(dirname "$0")"

# ---------- 1. 配置 ----------
if [ ! -f .env ]; then
    echo "== 未找到 .env，启动配置向导（3 个问题）=="
    ./setup.sh
    echo
fi

# 补齐历史 .env 里可能缺的项（幂等）
ensure_kv() { # ensure_kv KEY DEFAULT
    grep -qE "^$1=.+" .env 2>/dev/null || sed -i "s|^$1=.*|$1=$2|" .env 2>/dev/null || echo "$1=$2" >> .env
}
data_dir="$(pwd)/data"
if ! grep -qE '^ARTEX_HOST_DATA_DIR=.+' .env 2>/dev/null; then
    sed -i "s|^ARTEX_HOST_DATA_DIR=.*|ARTEX_HOST_DATA_DIR=${data_dir}|" .env
fi
if ! grep -qE '^POSTGRES_PASSWORD=.+' .env 2>/dev/null; then
    sed -i "s|^POSTGRES_PASSWORD=.*|POSTGRES_PASSWORD=$(head -c 48 /dev/urandom | base64 | tr -dc 'A-Za-z0-9' | head -c 24)|" .env
fi
if ! grep -qE '^ARTEX_GATEWAY_TOKEN=.+' .env 2>/dev/null; then
    sed -i "s|^ARTEX_GATEWAY_TOKEN=.*|ARTEX_GATEWAY_TOKEN=$(head -c 48 /dev/urandom | base64 | tr -dc 'A-Za-z0-9' | head -c 32)|" .env
fi

mkdir -p data/sca-data data/nuclei-templates
chmod 700 data 2>/dev/null || true

# ---------- 2. 构建 ----------
# 未安装 buildx 的 Docker 上 BuildKit 会直接失败，回退传统 builder
export DOCKER_BUILDKIT="${DOCKER_BUILDKIT:-0}"

case "${1:-}" in
  --no-build)
      echo "== 跳过构建，直接启动 =="
      docker compose up -d --no-build
      ;;
  --pull)
      echo "== 拉取官方基础镜像 =="
      docker compose pull artex-gateway postgres docker-socket-proxy || true
      echo "== 构建并启动 =="
      docker compose up -d --build
      ;;
  *)
      echo "== 构建并启动（首次约 20~40 分钟，之后走缓存几分钟）=="
      docker compose up -d --build
      ;;
esac

# ---------- 3. 提示 ----------
PORT=$(grep -E '^ARTEX_PORT=' .env 2>/dev/null | cut -d= -f2)
[ -n "${PORT:-}" ] || PORT=8787

echo
echo "════════ 完成 ════════"
echo "控制台：  http://<本机IP>:${PORT}   （首次进入 /setup 设置管理员密码）"
echo "本地访问：http://127.0.0.1:${PORT}"
echo "远程访问：用本机 IP，不要用 localhost —— 沙箱模式下 localhost 会被判为沙箱来源返回 403"
echo
echo "模型：    .env 里已配好则开箱可用；留空了就到「系统配置 → LLM 配置」填 Key"
echo "SCA：     首次调用 sca_scan 时自动初始化 NVD 库到 ./data/sca-data"
echo "模板更新：./scripts/update-tools.sh templates"
