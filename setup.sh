#!/bin/sh
# ARTEX 配置向导：只问 3 个问题，其余全部自动。
#
#   ./setup.sh                 # 交互式
#   ./setup.sh --yes           # 全默认（模型稍后在网页里配）
#
# 非交互（CI/脚本）：
#   LLM_PRESET=deepseek DEEPSEEK_KEY=sk-xxx NVD_API_KEY=xxx ./setup.sh --yes
set -eu

cd "$(dirname "$0")"
ENV_FILE=".env"
ASSUME_YES=0
[ "${1:-}" = "--yes" ] && ASSUME_YES=1

say() { printf '%s\n' "$*"; }
ask() { # ask <提示> <默认值>
  _prompt="$1"; _def="$2"; _ans=""
  if [ "$ASSUME_YES" = "1" ]; then printf '%s' "$_def"; return; fi
  printf '%s [%s]: ' "$_prompt" "$_def" >&2
  read -r _ans || true
  [ -n "${_ans:-}" ] && printf '%s' "$_ans" || printf '%s' "$_def"
}
rand() { head -c 48 /dev/urandom | base64 | tr -dc 'A-Za-z0-9' | head -c "${1:-24}"; }

say "════════ ARTEX 配置向导 ════════"
say "只需要回答 3 个问题（直接回车 = 用默认值）"
say ""

# ---------- 1. 模型 ----------
preset="${LLM_PRESET:-}"
provider=""; base_url=""; model=""; api_key=""
if [ -z "$preset" ] && [ "$ASSUME_YES" = "0" ]; then
  say "1) 用哪个模型？"
  say "   1) DeepSeek（便宜，推荐）"
  say "   2) OpenAI"
  say "   3) Anthropic Claude"
  say "   4) 自定义 OpenAI 兼容端点（中转/自建网关）"
  say "   5) 稍后在网页里配"
  case "$(ask '   选择' '1')" in
    2) preset=openai ;;
    3) preset=anthropic ;;
    4) preset=custom ;;
    5) preset=none ;;
    *) preset=deepseek ;;
  esac
fi
[ -n "${preset:-}" ] || preset=deepseek

case "$preset" in
  deepseek)
    provider=openai; base_url="https://api.deepseek.com/v1"; model="deepseek-chat"
    api_key="${DEEPSEEK_KEY:-$(ask '   DeepSeek API Key（可直接回车，稍后网页里填）' '')}"
    ;;
  openai)
    provider=openai; base_url=""; model="gpt-4.1"
    api_key="${OPENAI_KEY:-$(ask '   OpenAI API Key（可直接回车，稍后网页里填）' '')}"
    ;;
  anthropic)
    provider=anthropic; base_url=""; model="claude-sonnet-4-5"
    api_key="${ANTHROPIC_KEY:-$(ask '   Anthropic API Key（可直接回车，稍后网页里填）' '')}"
    ;;
  custom)
    provider=openai
    base_url="$(ask '   兼容端点 Base URL（如 https://your-gw/v1）' '')"
    model="$(ask '   模型名' '')"
    api_key="$(ask '   API Key' '')"
    ;;
  *) provider=""; base_url=""; model=""; api_key="" ;;
esac

# ---------- 2. NVD key（SCA 用，可选） ----------
nvd_key="${NVD_API_KEY:-}"
if [ -z "$nvd_key" ] && [ "$ASSUME_YES" = "0" ]; then
  say ""
  say "2) NVD API Key（可选，SCA 首次下载漏洞库更快；没有就回车）"
  say "   免费申请：https://nvd.nist.gov/developers/request-an-api-key"
  nvd_key="$(ask '   NVD API Key' '')"
fi

# ---------- 3. 端口 ----------
port="8787"
if [ "$ASSUME_YES" = "0" ]; then
  say ""
  say "3) 控制台端口（默认 8787）"
  port="$(ask '   端口' '8787')"
fi

# ---------- 生成 .env ----------
[ -f .env.example ] || { say "缺少 .env.example"; exit 1; }
cp .env.example "$ENV_FILE"

data_dir="$(pwd)/data"
pg_pass="$(rand 24)"
gw_token="$(rand 32)"

set_kv() { # set_kv KEY VALUE
  _k="$1"; _v="$2"
  if grep -qE "^${_k}=" "$ENV_FILE"; then
    esc=$(printf '%s' "$_v" | sed 's/[&|]/\\&/g')
    sed -i "s|^${_k}=.*|${_k}=${esc}|" "$ENV_FILE"
  else
    printf '%s=%s\n' "$_k" "$_v" >> "$ENV_FILE"
  fi
}

set_kv ARTEX_HOST_DATA_DIR "$data_dir"
set_kv POSTGRES_PASSWORD "$pg_pass"
set_kv ARTEX_GATEWAY_TOKEN "$gw_token"
set_kv NVD_API_KEY "$nvd_key"

if [ -n "$provider" ]; then
  set_kv ARTEX_LLM_PROVIDER "$provider"
  [ -n "$base_url" ] && set_kv ARTEX_LLM_BASE_URL "$base_url"
  [ -n "$model" ]    && set_kv ARTEX_LLM_MODEL "$model"
  case "$provider" in
    openai)    [ -n "$api_key" ] && set_kv OPENAI_API_KEY "$api_key" ;;
    anthropic) [ -n "$api_key" ] && set_kv ANTHROPIC_API_KEY "$api_key" ;;
  esac
fi
[ "$port" != "8787" ] && set_kv ARTEX_PORT "$port"

mkdir -p data/sca-data data/nuclei-templates

say ""
say "════════ 完成 ════════"
say "配置文件：$ENV_FILE"
say "  数据目录：$data_dir"
say "  模型：${preset}${model:+（$model）}${api_key:+ [已填 Key]}${api_key:- [Key 留空，稍后在网页里填]}"
say "  NVD Key：${nvd_key:-未填（SCA 首次下载会慢一些）}"
say ""
say "下一步："
say "  ./deploy.sh          # 构建并启动（首次约 20~40 分钟）"
say "  浏览器打开 http://<本机IP>:8787"
