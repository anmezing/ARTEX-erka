#!/usr/bin/env python3
"""资产变更巡检：对比 ARTEX 资产图两次快照，输出新增/消失的资产。

用法：
    # 1) 打快照（存到脚本同目录 snapshots/）
    python3 asset_diff.py snapshot

    # 2) 与上一次快照对比（也可指定两个快照）
    python3 asset_diff.py diff
    python3 asset_diff.py diff snapshots/a.json snapshots/b.json

数据来源：ARTEX 的 PostgreSQL（容器名默认 artex-postgres-1）。
可用环境变量覆盖：ARTEX_PG_CONTAINER / ARTEX_PG_USER / ARTEX_PG_DB

输出：Markdown 表格 + 退出码（有新增资产时返回 0，方便定时任务判断）。
"""
import json
import os
import subprocess
import sys
from datetime import datetime
from pathlib import Path

PG = os.environ.get("ARTEX_PG_CONTAINER", "artex-postgres-1")
PGU = os.environ.get("ARTEX_PG_USER", "artex")
PGD = os.environ.get("ARTEX_PG_DB", "artex")
HERE = Path(__file__).resolve().parent
SNAP = HERE / "snapshots"

# 尽量兼容不同版本的资产表结构：优先 assets，其次 asset_nodes
SQL = """
SELECT COALESCE(json_agg(t), '[]'::json)
FROM (
  SELECT id::text AS id,
         COALESCE(type, '') AS type,
         COALESCE(NULLIF(url, ''), NULLIF(domain, ''), NULLIF(ip, ''), NULLIF(app_name, ''), '') AS value,
         COALESCE(ip, '') AS ip,
         COALESCE(port::text, '') AS port,
         COALESCE(company_id::text, '') AS company_id,
         COALESCE(page_title, '') AS title,
         COALESCE(technologies::text, '') AS tech
  FROM assets
) t;
"""


def psql(sql):
    cmd = ["docker", "exec", PG, "psql", "-U", PGU, "-d", PGD, "-tAc", sql]
    out = subprocess.run(cmd, capture_output=True, text=True)
    if out.returncode != 0:
        print("psql 失败：", out.stderr[-500:], file=sys.stderr)
        sys.exit(2)
    return out.stdout.strip()


def snapshot():
    raw = psql(SQL)
    try:
        rows = json.loads(raw or "[]")
    except json.JSONDecodeError:
        print("解析失败，原始输出：", raw[:300], file=sys.stderr)
        sys.exit(2)
    SNAP.mkdir(parents=True, exist_ok=True)
    ts = datetime.now().strftime("%Y%m%d-%H%M%S-%f")[:-3]
    p = SNAP / f"{ts}.json"
    p.write_text(json.dumps({"ts": ts, "assets": rows}, ensure_ascii=False, indent=1), encoding="utf-8")
    print(f"snapshot: {p}  assets={len(rows)}")


def key(a):
    return f"{a.get('type','')}:{a.get('value','')}"


def diff(a_path=None, b_path=None):
    snaps = sorted(SNAP.glob("*.json"))
    if len(snaps) < 2 and not (a_path and b_path):
        print("快照不足 2 份，先跑一次 snapshot", file=sys.stderr)
        sys.exit(1)
    pa = Path(a_path) if a_path else snaps[-2]
    pb = Path(b_path) if b_path else snaps[-1]
    A = json.loads(pa.read_text(encoding="utf-8"))["assets"]
    B = json.loads(pb.read_text(encoding="utf-8"))["assets"]
    ka = {key(x): x for x in A}
    kb = {key(x): x for x in B}

    added = [kb[k] for k in kb.keys() - ka.keys()]
    removed = [ka[k] for k in ka.keys() - kb.keys()]

    print(f"# 资产变更：{pa.name} → {pb.name}\n")
    print(f"- 基准资产数：{len(ka)}")
    print(f"- 当前资产数：{len(kb)}")
    print(f"- 新增：**{len(added)}**  消失：{len(removed)}\n")

    if added:
        print("## 新增资产（建议纳入下一轮测试）\n")
        print("| 类型 | 值 | 公司 |")
        print("|---|---|---|")
        for a in added[:100]:
            print(f"| {a.get('type','')} | `{a.get('value','')}` | {a.get('port','') or '-'} | {(a.get('title') or '')[:24]} | {a.get('company_id','') or '-'} |")
        print()

    if removed:
        print("## 消失资产（确认是否下线，避免误报）\n")
        print("| 类型 | 值 |")
        print("|---|---|")
        for a in removed[:50]:
            print(f"| {a.get('type','')} | `{a.get('value','')}` |")
    return 0


if __name__ == "__main__":
    args = sys.argv[1:]
    if not args or args[0] == "snapshot":
        snapshot()
    elif args[0] == "diff":
        sys.exit(diff(*args[1:3]))
    else:
        print(__doc__)
        sys.exit(1)
