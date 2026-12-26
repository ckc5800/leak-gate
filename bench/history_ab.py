"""M4.1 이력 A/B: python -m bench.history_ab <저장소[@N][=이름]>... [--deny 파일] [--out results/m41_history.json]

M4 와 같은 방식(bench.history)으로 커밋을 다시 밟되, 커밋마다 같은 입력으로 여러 탐지기를 돌려
기준(M3.1)이 낸 발견 중 무엇이 빠지는지 본다.

- '@N' 은 첫 부모 기준 N번째 커밋까지만 밟는다(M4 때의 커밋 수에 맞추려고).
- '=이름' 은 결과에 쓸 저장소 이름(재작성 전 사본을 원래 이름으로 보고하려고).
- M7.1: --base·--variants 로 비교 대상을 고르고(--allow-add 면 기준에 없던 발견도 허용해 ADD 로 찍는다),
  커밋 단위로 기준만 막은 커밋·변형만 막은 커밋 수를 센다.
- 화면에는 기준에서 빠진 발견을 경로와 함께, 용어 일치는 앞뒤 문맥까지 찍는다(사람이 하나씩 판정, 화면 출력은 저장소 밖에 둔다).
  결과 파일에는 개수와 시간만 남긴다.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from collections import Counter
from pathlib import Path
from time import perf_counter

from bench.history import MAX_BLOB, Blobs, changed_paths, git, load_deny, tree
from leakgate.gate import DETECTORS
from leakgate.rules.assets import TEXT_EXT
from leakgate.rules.decode import views

BASE = "m31"
VARIANTS = ["m41_left_ctx", "m41_left_cs", "m41_both_ctx", "m41_both_cs"]


def parse_spec(spec: str) -> tuple[Path, int | None, str]:
    name = None
    if "=" in spec:
        spec, name = spec.rsplit("=", 1)
    n = None
    if "@" in spec:
        spec, k = spec.rsplit("@", 1)
        n = int(k)
    path = Path(spec)
    return path, n, name or path.name


def contexts(data: bytes, path: str, term: str, width: int = 12) -> list[str]:
    tb = term.encode("utf-8")
    out = []
    for where, v in views(data, path, pdf_text=True, normalize=True):
        low, t = v.lower(), tb.lower()
        i = low.find(t)
        while i != -1 and len(out) < 3:
            a, b = max(0, i - width), i + len(t) + width
            out.append(f"{where}: {v[a:b]!r}")
            i = low.find(t, i + 1)
        if len(out) >= 3:
            break
    return out


def replay(repo: Path, n: int | None, name: str, deny: list[str], base: str = BASE,
           variants: list[str] | None = None, allow_add: bool = False) -> dict:
    variants = VARIANTS if variants is None else variants
    revs = git(repo, "rev-list", "--reverse", "--first-parent", "HEAD").decode().split()
    if n is not None:
        revs = revs[:n]
    blobs = Blobs(repo)
    dets = [base, *variants]
    rows = {"commits": len(revs), "changed_files": 0,
            **{d: {"commits_flagged": 0, "by_class": Counter(), "dropped_vs_base": Counter(), "added_vs_base": Counter(),
                   "commits_only_base": 0, "commits_only_variant": 0, "ms": 0.0} for d in dets}}
    for rev in revs:
        ch = changed_paths(repo, rev)
        if not ch:
            continue
        files: dict[str, bytes] = {}
        for p, (sha, size) in tree(repo, rev).items():
            if p in ch:
                files[p] = b"" if size > MAX_BLOB else blobs.get(sha)
            elif p.lower().endswith(TEXT_EXT) or p in ("_config.yml", ".nojekyll"):
                files[p] = blobs.get(sha)
            else:
                files[p] = b""
        ch = [p for p in ch if p in files]
        rows["changed_files"] += len(ch)
        found = {}
        for d in dets:
            t0 = perf_counter()
            fs = DETECTORS[d](files, ch, deny)
            rows[d]["ms"] += (perf_counter() - t0) * 1000
            keys = {(f.cls, f.path, f.detail.rsplit(" ", 1)[-1] if f.cls == "denylisted_term" else "") for f in fs}
            found[d] = keys
            if keys:
                rows[d]["commits_flagged"] += 1
                for c, p in {(c, p) for c, p, _ in keys}:
                    rows[d]["by_class"][c] += 1
        for d in variants:
            extra = found[d] - found[base]
            assert allow_add or not extra, f"{d} 가 기준에 없는 발견을 냈다: {name} {rev[:7]} {extra}"
            if found[base] and not found[d]:
                rows[d]["commits_only_base"] += 1
                print(f"[{name} {rev[:7]}] {d} COMMIT-DROP")
            if found[d] and not found[base]:
                rows[d]["commits_only_variant"] += 1
                print(f"[{name} {rev[:7]}] {d} COMMIT-ADD")
            for cls, p, term in sorted(extra):
                rows[d]["added_vs_base"][cls] += 1
                print(f"[{name} {rev[:7]}] {d} ADD {cls} {p}")
                if cls == "denylisted_term":
                    for c in contexts(files[p], p, term):
                        print(f"      {c}")
            for cls, p, term in sorted(found[base] - found[d]):
                rows[d]["dropped_vs_base"][cls] += 1
                print(f"[{name} {rev[:7]}] {d} DROP {cls} {p}")
                if cls == "denylisted_term":
                    for c in contexts(files[p], p, term):
                        print(f"      {c}")
    blobs.close()
    for d in dets:
        rows[d]["by_class"] = dict(rows[d]["by_class"])
        rows[d]["dropped_vs_base"] = dict(rows[d]["dropped_vs_base"])
        rows[d]["added_vs_base"] = dict(rows[d]["added_vs_base"])
        rows[d]["ms"] = round(rows[d]["ms"], 1)
    return rows


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("repos", nargs="+")
    ap.add_argument("--deny", default=str(Path(os.path.expanduser("~")) / ".leak-gate" / "denylist.txt"))
    ap.add_argument("--out", default="results/m41_history.json")
    ap.add_argument("--base", default=BASE)
    ap.add_argument("--variants", default=",".join(VARIANTS))
    ap.add_argument("--allow-add", action="store_true")
    args = ap.parse_args()
    deny = load_deny(Path(args.deny))
    variants = args.variants.split(",")
    summary = {"deny_terms": len(deny), "base": args.base, "variants": variants, "repos": {}}
    for spec in args.repos:
        path, n, name = parse_spec(spec)
        t0 = perf_counter()
        summary["repos"][name] = replay(path, n, name, deny, args.base, variants, args.allow_add)
        summary["repos"][name]["wall_s"] = round(perf_counter() - t0, 1)
        sys.stdout.flush()
    keys = ("commits_flagged", "commits_only_base", "commits_only_variant", "ms")
    tot = {d: {**{k: 0 for k in keys}, "dropped_vs_base": Counter(), "added_vs_base": Counter()}
           for d in [args.base, *variants]}
    for r in summary["repos"].values():
        for d in tot:
            for k in keys:
                tot[d][k] += r[d][k]
            tot[d]["dropped_vs_base"].update(r[d]["dropped_vs_base"])
            tot[d]["added_vs_base"].update(r[d]["added_vs_base"])
    summary["total"] = {"commits": sum(r["commits"] for r in summary["repos"].values()),
                        **{d: {**{k: round(v[k], 1) for k in keys}, "dropped_vs_base": dict(v["dropped_vs_base"]),
                               "added_vs_base": dict(v["added_vs_base"])} for d, v in tot.items()}}
    print(json.dumps(summary["total"], ensure_ascii=False, indent=1))
    Path(args.out).write_text(json.dumps(summary, ensure_ascii=False, indent=1), encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
