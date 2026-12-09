#!/bin/sh
# ARTEX 渗透工具升级管理
#
#   ./scripts/update-tools.sh list        # 列出锁定的版本
#   ./scripts/update-tools.sh templates   # 只更新 nuclei 模板到挂载卷（秒级生效，无需重建镜像）
#   ./scripts/update-tools.sh binaries    # 按 VERSIONS.json 重建沙箱镜像（改二进制版本时用）
#   ./scripts/update-tools.sh check       # 检查上游是否有更新版本（不安装）
#
# 设计原则：
#   - 二进制跟镜像走：版本可复现、可审计；升级=重建
#   - 模板/字典走挂载卷：更新频繁、纯数据，不需要重建镜像
set -eu

cd "$(dirname "$0")/.."
VERSIONS="VERSIONS.json"
GH_PROXY="${GH_PROXY:-https://gh-proxy.com}"

# 从 .env 读数据目录（默认 ./data）
DATA_DIR="$(grep -E '^ARTEX_HOST_DATA_DIR=' .env 2>/dev/null | cut -d= -f2- || true)"
[ -n "${DATA_DIR:-}" ] || DATA_DIR="$(pwd)/data"
TPL_DIR="${DATA_DIR%/}/nuclei-templates"

json_val() { # json_val <key> <field>
  python3 - "$VERSIONS" "$1" "$2" <<'PY'
import json,sys
d=json.load(open(sys.argv[1]))
v=d.get(sys.argv[2],{})
print(v.get(sys.argv[3],""))
PY
}

case "${1:-list}" in
  list)
    echo "== 当前锁定版本（$VERSIONS）=="
    python3 - "$VERSIONS" <<'PY'
import json,sys
d=json.load(open(sys.argv[1]))
print(f"{'工具':<20}{'版本':<18}{'可热更新'}")
for k,v in d.items():
    if k.startswith('_'): continue
    print(f"{k:<20}{str(v.get('version','')):<18}{'是' if v.get('updatable') else '否'}")
PY
    echo
    echo "镜像内实际版本："
    docker run --rm --entrypoint sh artex-sandbox-sca:1.0 -c \
      'printf "nuclei      "; nuclei -version 2>/dev/null | head -1; \
       printf "subfinder   "; subfinder -version 2>/dev/null | grep -o "v[0-9.]*" | head -1; \
       printf "ffuf        "; ffuf -V 2>/dev/null; \
       printf "sqlmap      "; sqlmap --version 2>/dev/null | tail -1; \
       printf "templates   "; find /opt/nuclei-templates -name "*.yaml" 2>/dev/null | wc -l' 2>/dev/null || echo "（镜像未构建）"
    ;;

  templates)
    echo "== 更新 nuclei 模板 → $TPL_DIR =="
    mkdir -p "$TPL_DIR"
    tmp=$(mktemp -d)
    echo "下载模板包…"
    curl -fsSL --retry 3 --max-time 900 \
      "${GH_PROXY}/https://github.com/projectdiscovery/nuclei-templates/archive/refs/heads/main.zip" \
      -o "$tmp/tpl.zip"
    unzip -q "$tmp/tpl.zip" -d "$tmp/x"
    rm -rf "${TPL_DIR:?}"/*
    cp -r "$tmp/x/nuclei-templates-main/." "$TPL_DIR/"
    echo "updated_at=$(date -u +%Y-%m-%dT%H:%M:%SZ)" > "$TPL_DIR/.version"
    rm -rf "$tmp"
    echo "完成：模板 $(find "$TPL_DIR" -name '*.yaml' | wc -l) 个"
    echo "下次任务生效（沙箱挂载 /opt/nuclei-templates-extra，优先于镜像基线）"
    ;;

  binaries)
    echo "== 按 $VERSIONS 重建沙箱镜像 =="
    args=""
    for pair in "nuclei:NUCLEI_VERSION" "subfinder:SUBFINDER_VERSION" "ffuf:FFUF_VERSION" "dependency-check:DC_VERSION"; do
      key=${pair%%:*}; arg=${pair##*:}
      ver=$(json_val "$key" version)
      [ -n "$ver" ] && args="$args --build-arg $arg=$ver"
    done
    echo "build args:$args"
    DOCKER_BUILDKIT=0 docker build -f Dockerfile.sandbox.sca -t artex-sandbox-sca:1.0 $args .
    echo "完成。新任务自动使用新镜像；运行中的沙箱容器不受影响。"
    ;;

  check)
    echo "== 检查上游最新版本（仅查询，不安装）=="
    for repo in "projectdiscovery/nuclei" "projectdiscovery/subfinder" "ffuf/ffuf" "dependency-check/DependencyCheck"; do
      cur=$(json_val "$(echo "$repo" | cut -d/ -f2 | tr 'A-Z' 'a-z')" version 2>/dev/null || echo "")
      latest=$(curl -fsS -m 20 "${GH_PROXY}/https://api.github.com/repos/$repo/releases/latest" 2>/dev/null \
               | grep -m1 '"tag_name"' | sed 's/.*"tag_name": *"\([^"]*\)".*/\1/' || echo "?")
      printf "%-42s 当前=%-10s 最新=%s\n" "$repo" "${cur:-?}" "${latest:-查询失败}"
    done
    echo
    echo "升级：改 VERSIONS.json 的 version → ./scripts/update-tools.sh binaries"
    ;;

  *)
    sed -n '2,20p' "$0" | sed 's/^# \{0,1\}//'
    exit 1
    ;;
esac
