"""개인 문서 규칙 오탐 측정: python -m bench.personal_public <rag-preprocess-bench/data>

공개 한국어 문서 64개(allganize RAG-Evaluation-Dataset-KO, MIT, 페이지 단위 PDF 1,450쪽)는
개인 문서가 아니므로 막히면 원칙적으로 오탐이다. 문서 단위로 페이지들의 종류를 합쳐 판정한다.
본문과 값은 남기지 않고 종류 조합의 개수만 남긴다.
"""
from __future__ import annotations

import argparse
import json
import sys
from collections import Counter, defaultdict
from pathlib import Path

from bench.pdf_text import m_tounicode
from leakgate.rules.personal import STRONG, kinds_in


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("data")
    ap.add_argument("--out", default="results/m31_personal_public.json")
    args = ap.parse_args()
    pages = sorted((Path(args.data) / "pages").glob("*/*.pdf"))
    texts = {p: m_tounicode(p.read_bytes()) for p in pages}
    out = {"docs": len({p.parent.name for p in pages}), "pages": len(pages), "variants": {}}
    docs_intl: dict[str, set] = defaultdict(set)
    for chk in (False, True):
        docs: dict[str, set] = defaultdict(set)
        for p, t in texts.items():
            docs[p.parent.name] |= kinds_in(t, rrn_checksum=chk)
            if not chk:
                docs_intl[p.parent.name] |= kinds_in(t, phone_intl=True)
        for strong in (False, True):
            fl = [k for k in docs.values() if len(k) >= 2 and (not strong or k & STRONG)]
            key = f"{'checksum' if chk else 'nocheck'}_{'strong' if strong else 'any2'}"
            out["variants"][key] = {"flagged_docs": len(fl),
                                    "combos": dict(Counter(",".join(sorted(k)) for k in fl))}
    # M3.1: 국제 표기·공백 구분 휴대폰까지 받는 경우(체크섬 없음, strong)
    fl = [k for k in docs_intl.values() if len(k) >= 2 and k & STRONG]
    out["variants"]["m31_phone_intl_strong"] = {"flagged_docs": len(fl), "combos": dict(Counter(",".join(sorted(k)) for k in fl))}
    out["docs_with_phone_intl"] = sum("phone" in k for k in docs_intl.values())
    kind_docs = Counter(k for ks in docs.values() for k in ks)
    out["docs_with_kind"] = dict(kind_docs)
    print(json.dumps(out, ensure_ascii=False, indent=1))
    Path(args.out).write_text(json.dumps(out, ensure_ascii=False, indent=1), encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
