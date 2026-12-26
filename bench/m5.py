"""M5 측정: python -m bench.m5 <저장소[=이름]>... [--last 20] [--out results/m5.json]

저장소마다 최근 커밋 최대 N개에 대해
- 기준: 이력 재생과 같은 입력(commit_input) + GATE 의 판정(사유, 경로)
- range: `leakgate.cli.check_range(<커밋>^..<커밋>)` 의 판정
- staged: 임시 클론에서 그 커밋을 꺼낸 뒤 `git reset --soft HEAD~1` 로 인덱스만 그 커밋 내용으로 두고,
  `python -m leakgate staged` 를 새 프로세스로 띄워 판정과 시작~끝 시간을 잰다(훅이 실제로 쓰는 경로)
허용 목록은 비교에서 빼려고 셋 모두 쓰지 않는다(staged 는 임시 클론에서 .leakgate-allow 를 인덱스에서 지운다).
임시 클론은 저장소 밖(--tmp)에 만들고 끝나면 지운다. 화면에는 불일치만 찍고 결과 파일에는 개수와 시간만 남긴다.
"""
from __future__ import annotations

import argparse
import json
import math
import os
import shutil
import statistics
import subprocess
import sys
import tempfile
from pathlib import Path
from time import perf_counter

from leakgate.cli import ALLOW_FILE, check_range, load_deny
from leakgate.gate import GATE
from leakgate.gitio import Blobs, commit_input, git

SRC = Path(__file__).resolve().parents[1] / "src"


def keys(fs) -> set[tuple[str, str]]:
    return {(f.cls, f.path) for f in fs}


def parse_cli(text: str) -> set[tuple[str, str]]:
    out = set()
    for ln in text.splitlines():
        if ln.startswith("  "):
            parts = ln.strip().split("  ")
            if len(parts) >= 2:
                out.add((parts[0].strip(), parts[1].strip()))
    return out


def run_repo(src: Path, name: str, last: int, deny: list[str], tmp_root: Path) -> dict:
    revs = git(src, "rev-list", "--first-parent", "HEAD").decode().split()[:last][::-1]
    blobs = Blobs(src)
    tmp = Path(tempfile.mkdtemp(prefix="lg_m5_", dir=tmp_root))
    rows = {"commits": 0, "parity_range": 0, "parity_staged": 0, "flagged": 0, "staged_ms": []}
    env = {**os.environ, "PYTHONPATH": str(SRC), "PYTHONIOENCODING": "utf-8"}
    try:
        subprocess.run(["git", "clone", "-q", "--no-checkout", str(src), str(tmp / "w")], check=True)
        w = tmp / "w"
        subprocess.run(["git", "config", "core.autocrlf", "false"], cwd=w, check=True)
        for rev in revs:
            files, ch, _ = commit_input(src, rev, blobs)
            if not ch:
                continue
            rows["commits"] += 1
            base = keys(GATE(files, ch, deny))
            rows["flagged"] += bool(base)
            rng, _ = check_range(src, f"{rev}^..{rev}", deny, use_allow=False)
            r = keys(rng.get(rev, []))
            subprocess.run(["git", "checkout", "-q", "-f", "--detach", rev], cwd=w, check=True)
            has_parent = subprocess.run(["git", "rev-parse", "-q", "--verify", rev + "^"], cwd=w,
                                        capture_output=True).returncode == 0
            if has_parent:
                subprocess.run(["git", "reset", "-q", "--soft", "HEAD~1"], cwd=w, check=True)
            else:
                subprocess.run(["git", "symbolic-ref", "HEAD", "refs/heads/lg-unborn"], cwd=w, check=True)  # 첫 커밋: 아직 없는 브랜치로
            if ALLOW_FILE in files:
                subprocess.run(["git", "rm", "-q", "--cached", ALLOW_FILE], cwd=w, check=True)
            t0 = perf_counter()
            p = subprocess.run([sys.executable, "-m", "leakgate", "staged"], cwd=w, env=env,
                               capture_output=True, text=True, encoding="utf-8")
            rows["staged_ms"].append((perf_counter() - t0) * 1000)
            st = parse_cli(p.stderr) if p.returncode == 1 else set()
            if p.returncode not in (0, 1):
                print(f"[{name} {rev[:7]}] staged 오류: {p.stderr.strip()[:200]}")
            if ALLOW_FILE in ch:  # 허용 목록 파일 자체를 빼고 비교
                base = {k for k in base if k[1] != ALLOW_FILE}
                r = {k for k in r if k[1] != ALLOW_FILE}
            rows["parity_range"] += r == base
            rows["parity_staged"] += st == base
            if r != base or st != base:
                print(f"[{name} {rev[:7]}] 불일치 기준-range {sorted(base ^ r)} 기준-staged {sorted(base ^ st)}")
    finally:
        blobs.close()
        shutil.rmtree(tmp, ignore_errors=True)
    ms = sorted(rows.pop("staged_ms"))
    if ms:
        rows["staged_ms"] = {"p50": round(statistics.median(ms)), "p95": round(ms[max(0, math.ceil(0.95 * len(ms)) - 1)]),
                             "max": round(ms[-1])}
        rows["_all_ms"] = ms
    return rows


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("repos", nargs="+")
    ap.add_argument("--last", type=int, default=20)
    ap.add_argument("--deny")
    ap.add_argument("--tmp", default=tempfile.gettempdir())
    ap.add_argument("--out", default="results/m5.json")
    a = ap.parse_args()
    deny = load_deny(a.deny)
    out = {"deny_terms": len(deny), "last": a.last, "repos": {}}
    all_ms: list[float] = []
    for spec in a.repos:
        path, _, name = spec.partition("=")
        r = run_repo(Path(path), name or Path(path).name, a.last, deny, Path(a.tmp))
        all_ms += r.pop("_all_ms", [])
        out["repos"][name or Path(path).name] = r
        print(name or path, r, flush=True)
    tot = {k: sum(r[k] for r in out["repos"].values()) for k in ("commits", "parity_range", "parity_staged", "flagged")}
    all_ms.sort()
    tot["staged_ms"] = {"p50": round(statistics.median(all_ms)), "p95": round(all_ms[max(0, math.ceil(0.95 * len(all_ms)) - 1)]),
                        "max": round(all_ms[-1])}
    out["total"] = tot
    print(json.dumps(tot, ensure_ascii=False))
    Path(a.out).write_text(json.dumps(out, ensure_ascii=False, indent=1), encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
