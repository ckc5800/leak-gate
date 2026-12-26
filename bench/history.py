"""M4 실제 이력 재생: python -m bench.history <저장소 경로>... [--deny 파일] [--out results/m4_history.json]

저장소의 첫 커밋부터 HEAD 까지(첫 부모 기준) 커밋을 하나씩 다시 밟으며, 그 커밋에 게이트가
pre-commit 훅으로 걸려 있었다면 막혔을지를 본다.

- 커밋 입력은 케이스와 같다: files = 그 시점 저장소 전체(텍스트는 내용, 자산은 존재만),
  changed = 그 커밋에서 추가·수정·이름 바뀐 경로. changed 는 확장자와 상관없이 실제 바이트를 넣는다
  (압축 문서 안의 개인정보를 보려면 내용이 있어야 한다).
- 거부 목록은 저장소 밖 파일에서 읽는다(기본 %USERPROFILE%/.leak-gate/denylist.txt). 목록이 비면 용어 규칙은 0이다.
- 화면에는 걸린 경로를 출력하고(사람이 하나씩 판정), 결과 파일에는 개수와 시간만 남긴다.
  거부 목록 일치는 화면에도 용어를 찍지 않는다.
- GATE 는 현재 채택 구성이다. M4 결과(results/m4_history.json)는 M3.1 로 잰 것이고, M3.1 과 M4.1 비교는 bench.history_ab 로 한다.
"""
from __future__ import annotations

import argparse
import json
import math
import os
import statistics
import sys
from collections import Counter
from pathlib import Path
from time import perf_counter

from leakgate.baselines import current_practice
from leakgate.gate import GATE
from leakgate.gitio import MAX_BLOB, Blobs, changed_paths, commit_input, git, tree  # noqa: F401 (bench.history_ab 가 가져다 씀)


def replay(repo: Path, deny: list[str], show: bool = True) -> dict:
    revs = git(repo, "rev-list", "--reverse", "--first-parent", "HEAD").decode().split()
    blobs = Blobs(repo)
    rows = {"commits": len(revs), "changed_files": 0, "big_files_skipped": 0,
            "gate": {"commits_flagged": 0, "files_flagged": 0, "by_class": Counter()},
            "current_practice": {"commits_flagged": 0, "files_flagged": 0}}
    gate_ms: list[float] = []
    for rev in revs:
        files, ch, big = commit_input(repo, rev, blobs)
        if not ch:
            continue
        rows["big_files_skipped"] += big
        rows["changed_files"] += len(ch)
        t0 = perf_counter()
        fs = GATE(files, ch, deny)
        gate_ms.append((perf_counter() - t0) * 1000)
        cp = current_practice(files, ch, deny)
        if fs:
            rows["gate"]["commits_flagged"] += 1
            flagged = {(f.cls, f.path) for f in fs}
            rows["gate"]["files_flagged"] += len({p for _, p in flagged})
            for c, _ in flagged:
                rows["gate"]["by_class"][c] += 1
            if show:
                for f in sorted(fs, key=lambda f: (f.cls or "", f.path)):
                    shown = "" if f.cls == "denylisted_term" else f.detail
                    print(f"[{repo.name} {rev[:7]}] {f.cls} {f.path} {shown}")
        if cp:
            rows["current_practice"]["commits_flagged"] += 1
            rows["current_practice"]["files_flagged"] += len({f.path for f in cp})
    blobs.close()
    rows["gate"]["by_class"] = dict(rows["gate"]["by_class"])
    if gate_ms:
        srt = sorted(gate_ms)
        p95 = srt[max(0, math.ceil(0.95 * len(srt)) - 1)]  # 최근접 순위(표본이 작아도 max 를 넘지 않음)
        rows["gate_ms_per_commit"] = {"p50": round(statistics.median(gate_ms), 1),
                                      "p95": round(p95, 1), "max": round(max(gate_ms), 1)}
    return rows


def load_deny(path: Path) -> list[str]:
    if not path.exists():
        return []
    return [ln.strip() for ln in path.read_text(encoding="utf-8").splitlines()
            if ln.strip() and not ln.lstrip().startswith("#")]


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("repos", nargs="+")
    ap.add_argument("--deny", default=str(Path(os.path.expanduser("~")) / ".leak-gate" / "denylist.txt"))
    ap.add_argument("--out", default="results/m4_history.json")
    args = ap.parse_args()
    deny = load_deny(Path(args.deny))
    summary = {"deny_terms": len(deny), "repos": {}}
    for r in args.repos:
        repo = Path(r)
        t0 = perf_counter()
        summary["repos"][repo.name] = replay(repo, deny)
        summary["repos"][repo.name]["wall_s"] = round(perf_counter() - t0, 1)
    print(json.dumps(summary, ensure_ascii=False, indent=1))
    Path(args.out).write_text(json.dumps(summary, ensure_ascii=False, indent=1), encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
