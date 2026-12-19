"""케이스 측정: python -m bench.run [--out results/m1.json]

대조군과 현재 게이트 후보를 같은 케이스로 함께 돌린다."""
from __future__ import annotations

import argparse
import json
import platform
import sqlite3
import sys
import zlib
from datetime import datetime, timezone
from pathlib import Path

from bench.cases import DENY, build_cases, fingerprint
from bench.score import run, summarize
from leakgate.gate import DETECTORS
from leakgate.case import CLASSES

SHORT = {
    "path_pollution": "경로",
    "personal_document": "문서",
    "unreferenced_asset": "이미지",
    "denylisted_term": "고객사명",
    "internal_address": "주소",
}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="results/m1.json")
    args = ap.parse_args()

    cases = build_cases()
    meta = {
        "case_fingerprint": fingerprint(cases),
        "n_cases": len(cases),
        "python": platform.python_version(),
        # 케이스 바이트(zip·gzip·PDF 압축, sqlite 헤더)가 이 두 버전에 따라 달라져 지문도 바뀐다
        "zlib": zlib.ZLIB_RUNTIME_VERSION,
        "sqlite": sqlite3.sqlite_version,
        "at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
    }
    results = {}
    for name, det in DETECTORS.items():
        results[name] = summarize(run(cases, det, DENY))

    head = "| 탐지기 | 게이트 재현율 | 사유 일치 | 오탐 | " + " | ".join(SHORT[k] for k in CLASSES) + " |"
    print(f"케이스 {meta['n_cases']}개, 지문 {meta['case_fingerprint']}\n")
    print(head)
    print("|" + "---|" * (4 + len(CLASSES)))
    for name, s in results.items():
        cells = [f"{s['per_class'][k]['caught']}/{s['per_class'][k]['n']}" for k in CLASSES]
        print(f"| {name} | {s['caught']}/{s['positives']} | {s['attributed']}/{s['positives']} | "
              f"{s['clean']['flagged']}/{s['clean']['n']} | " + " | ".join(cells) + " |")
    print()
    for name, s in results.items():
        missed = [i for k in CLASSES for i in s["per_class"][k]["missed"]]
        print(f"{name}: 놓침 {missed} / 오탐 {s['clean']['false_positives']}")

    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps({"runmeta": meta, "results": results}, ensure_ascii=False, indent=1), encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
