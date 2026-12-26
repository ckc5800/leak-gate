"""홀드아웃 측정: python -m bench.holdout_run [--set v1|v2] [--out results/holdout_<set>.json]

bench/holdout.py 를 커밋(사전 등록)한 뒤에만 돌린다. 결과는 고치지 않고 그대로 남긴다."""
from __future__ import annotations

import argparse
import json
import platform
import subprocess
import sys
import zlib
from datetime import datetime, timezone
from pathlib import Path

from bench.cases import fingerprint
from bench.holdout import DENY, build_holdout
from bench.holdout_v2 import build_holdout_v2
from bench.score import run, summarize
from leakgate.case import CLASSES
from leakgate.gate import DETECTORS

REPORT = ["current_practice", "m1_resolve", "m2_decode_strict", "m3_nocheck_strong", "m31"]
M71 = ["m41_left_ctx", "m71", "m71_off_paths", "m71_off_hangul_ascii", "m71_off_views", "m71_off_personal_text",
       "m71_off_binary_norm"]


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--set", choices=["v1", "v2"], default="v1")
    ap.add_argument("--out", default=None)
    ap.add_argument("--m71", action="store_true", help="M7.1 비교 탐지기로 돌린다")
    args = ap.parse_args()
    out = args.out or f"results/holdout_{args.set}.json"
    cases = build_holdout() if args.set == "v1" else build_holdout_v2()
    src = "bench/holdout.py" if args.set == "v1" else "bench/holdout_v2.py"
    by_id = {c.id: c for c in cases}
    reg = subprocess.run(["git", "log", "-1", "--format=%h", "--", src],
                         capture_output=True, text=True).stdout.strip()
    meta = {"set": args.set, "holdout_fingerprint": fingerprint(cases), "registered_in_commit": reg, "n_cases": len(cases),
            "python": platform.python_version(), "zlib": zlib.ZLIB_RUNTIME_VERSION,
            "at": datetime.now(timezone.utc).isoformat(timespec="seconds")}
    results = {k: summarize(run(cases, DETECTORS[k], DENY)) for k in (M71 if args.m71 else REPORT)}
    print(f"홀드아웃 {args.set} {meta['n_cases']}개, 지문 {meta['holdout_fingerprint']}, 등록 커밋 {reg}\n")
    print("| 탐지기 | 게이트 재현율 | 사유 일치 | 오탐 | " + " | ".join(CLASSES) + " |")
    print("|" + "---|" * (4 + len(CLASSES)))
    for k, s in results.items():
        cells = [f"{s['per_class'][c]['caught']}/{s['per_class'][c]['n']}" for c in CLASSES]
        print(f"| {k} | {s['caught']}/{s['positives']} | {s['attributed']}/{s['positives']} | "
              f"{s['clean']['flagged']}/{s['clean']['n']} | " + " | ".join(cells) + " |")
    for k in [k for k in ("m3_nocheck_strong", "m31") if k in results]:
        g = results[k]
        print(f"\n{k} 가 놓친 것:")
        for c in CLASSES:
            for i in g["per_class"][c]["missed"]:
                print(f"  {i}: {by_id[i].desc}")
        print(f"{k} 오탐:")
        for i in g["clean"]["false_positives"]:
            print(f"  {i}: {by_id[i].desc}")
    Path(out).write_text(json.dumps({"runmeta": meta, "results": results}, ensure_ascii=False, indent=1), encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
