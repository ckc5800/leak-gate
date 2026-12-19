"""실제 저장소 HEAD 전수 점검: python -m bench.real_head <저장소 경로>...

추적 중인 모든 파일을 '이번에 들어온 파일'로 보고 구조 규칙을 돌린다. 지금 저장소는
정리가 끝난 상태라 걸리는 것은 대부분 오탐 후보이고, 하나씩 눈으로 판정한다.
걸린 경로는 화면에만 출력하고 파일에는 개수만 남긴다(경로 이름 자체가 민감할 수 있음).
"""
from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path

from leakgate.rules import check_assets, check_paths
from leakgate.rules.assets import ASSET_EXT, TEXT_EXT, is_site


def tracked(repo: Path) -> list[str]:
    r = subprocess.run(["git", "-c", "core.quotepath=off", "ls-files", "-z"], cwd=repo, capture_output=True, check=True)
    return [p for p in r.stdout.decode("utf-8").split("\0") if p]


def load(repo: Path, paths: list[str]) -> dict[str, bytes]:
    files: dict[str, bytes] = {}
    for p in paths:
        low = p.lower()
        if low.endswith(TEXT_EXT) or p in ("_config.yml", ".nojekyll"):
            fp = repo / p
            files[p] = fp.read_bytes() if fp.exists() else b""
        else:
            files[p] = b""  # 자산은 존재만 알면 된다
    return files


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("repos", nargs="+")
    ap.add_argument("--out", default="results/m1_real_head.json")
    args = ap.parse_args()

    summary = {}
    for r in args.repos:
        repo = Path(r)
        paths = tracked(repo)
        files = load(repo, paths)
        row = {"tracked": len(paths), "path_pollution": len(check_paths(paths)), "site": is_site(files)}
        for f in check_paths(paths):
            print(f"[{repo.name}] 경로 {f.path}  ({f.detail})")
        if row["site"]:
            assets = [p for p in paths if p.lower().endswith(ASSET_EXT)]
            row["assets"] = len(assets)
            for mode in ("basename", "resolve"):
                fs = check_assets(files, assets, mode)
                row[f"unreferenced_{mode}"] = len(fs)
                for f in fs:
                    print(f"[{repo.name}] 미참조({mode}) {f.path}")
        summary[repo.name] = row
    print(json.dumps(summary, ensure_ascii=False, indent=1))
    Path(args.out).write_text(json.dumps(summary, ensure_ascii=False, indent=1), encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
