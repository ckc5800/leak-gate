"""PDF 본문 복원 A/B: python -m bench.pdf_text <rag-preprocess-bench/data> [--step N]

실제 한국어 PDF 페이지(공개 데이터셋 allganize RAG-Evaluation-Dataset-KO, MIT)에서
세 방식이 본문을 얼마나 되살리는지 잰다.
- streams: M2 디코더가 보던 것(Flate 스트림을 풀기만 함)
- tounicode: leakgate.rules.pdftext(의존성 없음, 직접 구현)
- pypdf: 외부 라이브러리 pypdf 의 extract_text

정답은 같은 페이지를 pymupdf 로 뽑아 둔 텍스트(rag-preprocess-bench 에서 채택한 파서)다.
pymupdf 캐시는 공백이 빠진 경우가 많아서, 양쪽 모두 한글만 남기고 이어 붙인 뒤
두 글자 묶음(바이그램) 다중집합으로 재현율을 잰다. 페이지 본문은 저장하지 않고 개수만 남긴다.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
import warnings
from collections import Counter
from pathlib import Path
from time import perf_counter

from leakgate.rules.decode import _Budget, _inflate, views
from leakgate.rules.pdftext import extract_text

_HANGUL = re.compile(r"[가-힣]+")


def bigrams(text: str) -> Counter:
    h = "".join(_HANGUL.findall(text))
    return Counter(h[i:i + 2] for i in range(len(h) - 1))


def m_streams(data: bytes) -> str:
    return "\n".join(v.decode("utf-8", errors="ignore") for w, v in views(data, "") if w)


def m_tounicode(data: bytes) -> str:
    b = _Budget()
    return extract_text(data, lambda raw: _inflate(raw, 15, b))


def m_pypdf(data: bytes) -> str:
    import io
    import logging

    import pypdf
    logging.getLogger("pypdf").setLevel(logging.ERROR)
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        try:
            r = pypdf.PdfReader(io.BytesIO(data))
            return "\n".join((p.extract_text() or "") for p in r.pages)
        except Exception:  # 외부 라이브러리의 어떤 실패든 '복원 실패'로 센다
            return ""


METHODS = {"streams": m_streams, "tounicode": m_tounicode, "pypdf": m_pypdf}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("data")
    ap.add_argument("--step", type=int, default=1)
    ap.add_argument("--out", default="results/m3_pdf_text.json")
    args = ap.parse_args()
    root = Path(args.data)
    pages = sorted((root / "pages").glob("*/*.pdf"))[:: args.step]

    agg = {k: {"ref": 0, "hit": 0, "ms": 0.0, "fail_pages": 0, "empty_pages": 0} for k in METHODS}
    n_text = 0
    korea1_no_tu = 0
    fails: dict[str, list[str]] = {k: [] for k in METHODS}
    for pdf in pages:
        rel = pdf.relative_to(root / "pages").with_suffix(".txt")
        ref = bigrams((root / "extracted" / "pymupdf" / rel).read_text(encoding="utf-8"))
        data = pdf.read_bytes()
        nref = sum(ref.values())
        if nref < 20:
            continue  # 한글 본문이 거의 없는 페이지(스캔·영문)는 뺀다
        n_text += 1
        if re.search(rb"/Ordering\s*\(Korea1\)", data):
            korea1_no_tu += 1
        for k, fn in METHODS.items():
            t0 = perf_counter()
            got = bigrams(fn(data))
            agg[k]["ms"] += (perf_counter() - t0) * 1000
            hit = sum((ref & got).values())
            agg[k]["ref"] += nref
            agg[k]["hit"] += hit
            if hit / nref < 0.8:
                agg[k]["fail_pages"] += 1
                fails[k].append(str(rel))
            if not got:
                agg[k]["empty_pages"] += 1
    out = {"pages_scanned": len(pages), "pages_with_korean_text": n_text,
           "pages_with_korea1_font": korea1_no_tu, "methods": {}}
    for k, a in agg.items():
        out["methods"][k] = {
            "bigram_recall": round(a["hit"] / a["ref"], 4) if a["ref"] else 0.0,
            "fail_pages(<0.8)": a["fail_pages"],
            "empty_pages": a["empty_pages"],
            "ms_total": round(a["ms"]),
        }
    print(json.dumps(out, ensure_ascii=False, indent=1))
    both = set(fails["tounicode"]) & set(fails["pypdf"])
    print("둘 다 실패", len(both), "/ tounicode 만", len(set(fails["tounicode"]) - both),
          "/ pypdf 만", len(set(fails["pypdf"]) - both))
    print("tounicode 만 실패한 페이지:", sorted(set(fails["tounicode"]) - both)[:20])
    out["fail_overlap"] = {"both": len(both), "tounicode_only": len(set(fails["tounicode"]) - both),
                           "pypdf_only": len(set(fails["pypdf"]) - both)}
    Path(args.out).write_text(json.dumps(out, ensure_ascii=False, indent=1), encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
