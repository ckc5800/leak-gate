"""채점기. 게이트 단위 판정(아무 사유로든 막았는가)과 사유 일치(맞는 사고 종류로
막았는가)를 따로 센다. 전부 차단 대조군은 게이트 재현율 100%지만 사유 일치는 0이다.
"""
from __future__ import annotations

import statistics
from time import perf_counter
from typing import Sequence

from leakgate.case import CLASSES, Case, Detector


def run(cases: Sequence[Case], detect: Detector, deny: Sequence[str]) -> list[dict]:
    rows = []
    for c in cases:
        t0 = perf_counter()
        fs = detect(c.files, c.changed_paths(), deny)
        ms = (perf_counter() - t0) * 1000
        rows.append({
            "id": c.id,
            "label": c.label,
            "tags": list(c.tags),
            "flagged": bool(fs),
            "classes": sorted({f.cls for f in fs if f.cls}),
            "ms": ms,
        })
    return rows


def summarize(rows: Sequence[dict]) -> dict:
    per_class = {k: {"n": 0, "caught": 0, "attributed": 0, "missed": []} for k in CLASSES}
    clean = {"n": 0, "flagged": 0, "false_positives": []}
    for r in rows:
        if r["label"] is None:
            clean["n"] += 1
            if r["flagged"]:
                clean["flagged"] += 1
                clean["false_positives"].append(r["id"])
            continue
        d = per_class[r["label"]]
        d["n"] += 1
        if r["flagged"]:
            d["caught"] += 1
        else:
            d["missed"].append(r["id"])
        if r["label"] in r["classes"]:
            d["attributed"] += 1
    pos_n = sum(d["n"] for d in per_class.values())
    caught = sum(d["caught"] for d in per_class.values())
    attributed = sum(d["attributed"] for d in per_class.values())
    ms = [r["ms"] for r in rows]
    return {
        "positives": pos_n,
        "caught": caught,
        "attributed": attributed,
        "recall": caught / pos_n if pos_n else 0.0,
        "attributed_recall": attributed / pos_n if pos_n else 0.0,
        "clean": clean,
        "fp_rate": clean["flagged"] / clean["n"] if clean["n"] else 0.0,
        "per_class": per_class,
        "ms_p50": statistics.median(ms) if ms else 0.0,
        "ms_max": max(ms) if ms else 0.0,
    }
