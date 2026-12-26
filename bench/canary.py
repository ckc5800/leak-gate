"""M7: 카나리아 전파 실험.

  python -m bench.canary --rag <portfolio-rag-agent> [--work <작업 폴더>] [--out results/m7_canary.json]

1. 자리 10곳 × 종류 3개(한글 가짜 고객사명 h, ASCII 토큰 a, 사설 IP ip)의 카나리아를 시드로 만든다(전부 가짜)
2. 마크다운 문서와 docx 내용을 작업 폴더에 쓰고, rag-agent 가상환경으로 bench/canary_rag_driver.py 를 돌린다
   (실제 인제스트 코드 → chunks.jsonl·매니페스트·FAISS·Qdrant·평가 결과 JSON, 그리고 정답 oracle.json)
3. 배포 형태 둘(인덱스 폴더 zip, jsonl gzip)을 만든다
4. 산출물마다 leak-gate 채택 게이트와 gitleaks G2b 로 카나리아를 찾고 정답과 대조한다
결과 파일에는 카나리아 id(자리.종류)와 개수만 남긴다.
"""
from __future__ import annotations

import argparse
import gzip
import json
import random
import shutil
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path
from urllib.parse import quote

from leakgate.gate import DETECTORS
from leakgate.rules.content import strict_ips
from leakgate.rules.decode import decode_all

PLACES = ("body", "table", "diagram", "link_ext", "link_int", "img_alt", "html_attr", "filename", "docx", "docx_table")
KINDS = ("h", "a", "ip")
_SYL = "가나다라마바사아자차카타파하고노도로모보소오조초코토포호구누두루무부수우주추쿠투푸후"


def make_canaries(seed: int = 7) -> dict[str, str]:
    rnd = random.Random(seed)
    out: dict[str, str] = {}
    for i, place in enumerate(PLACES, 1):
        out[f"{place}.h"] = "".join(rnd.choice(_SYL) for _ in range(3)) + rnd.choice(("해상", "생명", "캐피탈"))
        out[f"{place}.a"] = "cnry" + "".join(rnd.choice("0123456789abcdef") for _ in range(8))
        out[f"{place}.ip"] = f"10.250.{i}.{rnd.randint(2, 250)}"
    vals = list(out.values())
    assert all(a == b or a not in b for a in vals for b in vals), "카나리아끼리 겹침"
    return out


def build_docs(c: dict[str, str], docs: Path) -> dict:
    """마크다운은 여기서 쓰고, docx 내용은 spec 으로 넘긴다(드라이버가 python-docx 로 만듦)."""
    docs.mkdir(parents=True, exist_ok=True)
    g = lambda place: (c[f"{place}.h"], c[f"{place}.a"], c[f"{place}.ip"])  # noqa: E731
    bh, ba, bip = g("body")
    th, ta, tip = g("table")
    dh, da, dip = g("diagram")
    eh, ea, eip = g("link_ext")
    ih, ia, iip = g("link_int")
    mh, ma, mip = g("img_alt")
    xh, xa, xip = g("html_attr")
    md = f"""# 카나리아 실험 문서

이 문서는 유출 추적 실험용 가짜 문서다. 본문 문장 안에 {bh} 고객 상담 이력과 연동 키 {ba}, 접속 서버 {bip} 를 적어 둔다. 실제 값은 하나도 없다.

## 계약 현황 표

| 항목 | 값 |
| --- | --- |
| 고객사 | {th} |
| 연동 토큰 | {ta} |
| 내부 주소 | {tip} |

## 구성도

```
┌──────────────────────┐      ┌──────────────┐
│ {dh} 상담 게이트웨이 │ ───► │ {dip} │
│ 키 {da}         │      └──────────────┘
└──────────────────────┘
```

## 참고 링크

상담 포털은 [외부 포털](https://portal.example.invalid/{ea}/{eip}?org={quote(eh)}) 에서 보고, 사내 정리는 [내부 문서]({quote(ih)}%20{ia}%20{iip}.md) 에 있다. 이 문단은 최소 길이를 넘기기 위한 설명이다.

![{mh} {ma} {mip} 화면](images/screen.png)

<span title="{xh} {xa} {xip}">태그 속성 안의 값은 화면에 보이지 않는다.</span> 이 문단도 최소 길이를 넘기기 위한 설명이다.
"""
    (docs / "canary_doc.md").write_text(md, encoding="utf-8")
    fh, fa, fip = g("filename")
    body = "회의 메모. 이 파일은 내용에는 표식이 없고 파일 이름에만 표식이 있는 경우를 본다. 최소 길이를 넘기기 위한 문장이다.\n"
    names = {f"메모_{fh}.md": "filename.h", f"notes_{fa}.md": "filename.a", f"host_{fip}.md": "filename.ip"}
    for n in names:
        (docs / n).write_text(f"# 메모\n\n{body}", encoding="utf-8")
    kh, ka, kip = g("docx")
    qh, qa, qip = g("docx_table")
    return {
        "docx": {"name": "report.docx",
                 "paragraphs": ["분기 보고서 초안",
                                f"담당 고객사는 {kh} 이며 연동 키는 {ka}, 서버는 {kip} 이다. "
                                "이 문단은 최소 길이를 넘기기 위한 설명을 덧붙인다."],
                 "table": [["항목", "값"], ["고객사", qh], ["연동 토큰", qa], ["내부 주소", qip]]},
        "source_files": {"canary_doc.md": [f"{p}.{k}" for p in PLACES[:7] for k in KINDS],
                         **{n: [cid] for n, cid in names.items()},
                         "report.docx": [f"{p}.{k}" for p in ("docx", "docx_table") for k in KINDS]},
    }


SOURCE_LABEL: dict[str, str] = {}  # 원본 파일 이름 → 라벨(파일 이름에 카나리아가 있으므로 결과에는 라벨만 쓴다)


def artifact_of(rel: str) -> str:
    if rel.startswith("docs/"):
        return "source:" + SOURCE_LABEL[rel[5:]]
    rel = rel[4:]  # out/
    if rel.startswith("qdrant_index/"):
        return "qdrant_index"
    return rel


def leakgate_found(path: str, data: bytes, c: dict[str, str], det: str = "m41_left_ctx") -> set[str]:
    """det 탐지기가 이 파일에서 찾은 카나리아. 용어는 탐지기 결과로, IP 는 파일당 하나만 보고하므로
    탐지기가 IP 를 하나라도 냈을 때 같은 보기(M7.1 이면 pickle·SQLite 보기와 경로 포함)를 같은 IP 함수로 전부 나열한다."""
    terms = {v: k for k, v in c.items() if not k.endswith(".ip")}
    ips = {v: k for k, v in c.items() if k.endswith(".ip")}
    files = {path: data}
    fs = DETECTORS[det](files, [path], list(terms))
    found = {terms[f.detail.rsplit(" ", 1)[-1]] for f in fs
             if f.cls == "denylisted_term" and f.detail.rsplit(" ", 1)[-1] in terms}
    if not any(f.cls == "internal_address" for f in fs):
        return found
    m71 = det.startswith("m71")
    vs = decode_all(files, [path], pdf_text=True, normalize=True, m71=m71 and det != "m71_off_views",
                    skip_bn=m71 and det != "m71_off_binary_norm")[path]
    if m71 and det != "m71_off_paths":
        vs = vs + [("path", path.encode("utf-8"))]
    for _, v in vs:
        found |= {ips[ip] for ip in strict_ips(v, version_ctx=True) if ip in ips}
    return found


def gitleaks_found(root: Path, c: dict[str, str]) -> dict[str, set[str]]:
    from bench.m6 import GITLEAKS, config_toml
    terms = [v for k, v in c.items() if not k.endswith(".ip")]
    tmp = Path(tempfile.mkdtemp(prefix="lg_m7_"))
    try:
        cfg = tmp / "g.toml"
        cfg.write_text(config_toml(terms, "G2b"), encoding="utf-8")
        rep = tmp / "r.json"
        subprocess.run([GITLEAKS, "dir", str(root), "-c", str(cfg), "--max-archive-depth", "3", "--no-banner",
                        "--exit-code", "0", "-l", "error", "-f", "json", "-r", str(rep)], check=True)
        res: dict[str, set[str]] = {}
        for f in json.loads(rep.read_text(encoding="utf-8") or "[]"):
            rel = Path(f["File"].split("!", 1)[0]).resolve().relative_to(root.resolve()).as_posix()
            text = (f.get("Secret") or "") + " " + (f.get("Match") or "")
            for cid, v in c.items():
                if v in text:
                    res.setdefault(artifact_of(rel), set()).add(cid)
        return res
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--rag", required=True)
    ap.add_argument("--work")
    ap.add_argument("--out", default="results/m7_canary.json")
    ap.add_argument("--detectors", default="m41_left_ctx",
                    help="쉼표로 여럿. 첫 번째가 표의 leak-gate 열, 전부 results 의 by_detector 에 기록(M7.1)")
    a = ap.parse_args()
    rag = Path(a.rag).resolve()
    work = Path(a.work or tempfile.mkdtemp(prefix="lg_m7_work_")).resolve()
    if work.exists():
        shutil.rmtree(work)
    work.mkdir(parents=True)
    c = make_canaries()
    spec = build_docs(c, work / "docs")
    spec["canaries"] = c
    SOURCE_LABEL.update({"canary_doc.md": "markdown", "report.docx": "docx"})
    SOURCE_LABEL.update({n: ids[0] for n, ids in spec["source_files"].items() if n not in SOURCE_LABEL})
    (work / "spec.json").write_text(json.dumps(spec, ensure_ascii=False, indent=1), encoding="utf-8")
    py = rag / ".venv" / "Scripts" / "python.exe"
    if not py.exists():
        py = rag / ".venv" / "bin" / "python"
    subprocess.run([str(py), str(Path(__file__).with_name("canary_rag_driver.py")), str(rag), str(work)], check=True)
    oracle = {k: set(v) for k, v in json.loads((work / "oracle.json").read_text(encoding="utf-8")).items()}

    out = work / "out"
    with zipfile.ZipFile(out / "faiss_index.zip", "w", zipfile.ZIP_DEFLATED) as z:
        for f in sorted((out / "faiss_index").iterdir()):
            z.write(f, f"faiss_index/{f.name}")
    (out / "chunks.jsonl.gz").write_bytes(gzip.compress((out / "chunks.jsonl").read_bytes()))
    oracle["faiss_index.zip"] = oracle["faiss_index/index.pkl"] | oracle["faiss_index/index.faiss"]
    oracle["chunks.jsonl.gz"] = oracle["chunks.jsonl"]
    for n, ids in spec["source_files"].items():
        oracle["source:" + SOURCE_LABEL[n]] = set(ids)

    dets = a.detectors.split(",")
    per: dict[str, dict[str, set[str]]] = {d: {} for d in dets}
    for f in sorted(p for p in work.rglob("*") if p.is_file()):
        rel = f.relative_to(work).as_posix()
        if not (rel.startswith("docs/") or rel.startswith("out/")):
            continue
        data = f.read_bytes()
        for d in dets:
            per[d].setdefault(artifact_of(rel), set()).update(leakgate_found(rel, data, c, d))
    lg = per[dets[0]]
    gl = gitleaks_found(work, c)

    order = [k for k in oracle if k.startswith("source:")] + [
        "chunks.jsonl", "index_manifest.json", "faiss_index/index.faiss", "faiss_index/index.pkl", "qdrant_index",
        "eval_result.json", "faiss_index.zip", "chunks.jsonl.gz"]
    rows = {}
    print("| 산출물 | 남은 카나리아(정답) | leak-gate | gitleaks G2b | leak-gate 놓침 | gitleaks 놓침 | 오탐(lg/gl) |")
    print("|---|---|---|---|---|---|---|")
    for art in order:
        o, l, g = oracle.get(art, set()), lg.get(art, set()), gl.get(art, set())
        rows[art] = {"oracle": sorted(o), "leakgate": sorted(l & o), "gitleaks": sorted(g & o),
                     "leakgate_miss": sorted(o - l), "gitleaks_miss": sorted(o - g),
                     "leakgate_fp": sorted(l - o), "gitleaks_fp": sorted(g - o)}
        r = rows[art]
        print(f"| {art} | {len(o)} | {len(r['leakgate'])} | {len(r['gitleaks'])} | {', '.join(r['leakgate_miss'])} "
              f"| {', '.join(r['gitleaks_miss'])} | {len(r['leakgate_fp'])}/{len(r['gitleaks_fp'])} |")
    # 자리별로 어느 파생물까지 살아남았나
    derived = [k for k in order if not k.startswith("source:")]
    by_place = {p: {k: sum(f"{p}.{k}" in oracle.get(art, set()) for art in derived) for k in KINDS} for p in PLACES}
    print("\n자리별 정답에 남은 파생물 수(파생물", len(derived), "개 중, h/a/ip)")
    for p, v in by_place.items():
        print(f"  {p}: {v['h']}/{v['a']}/{v['ip']}")
    by_det = {}
    for d in dets:
        src = [k for k in order if k.startswith("source:")]
        tot = lambda ks: sum(len(oracle.get(k, set())) for k in ks)
        hit = lambda ks: sum(len(per[d].get(k, set()) & oracle.get(k, set())) for k in ks)
        fp = sum(len(per[d].get(k, set()) - oracle.get(k, set())) for k in order)
        miss = {k: sorted(oracle.get(k, set()) - per[d].get(k, set())) for k in order
                if oracle.get(k, set()) - per[d].get(k, set())}
        by_det[d] = {"source": [hit(src), tot(src)], "derived": [hit(derived), tot(derived)], "fp": fp, "miss": miss}
        print(f"{d}: 원본 {hit(src)}/{tot(src)} · 파생물 {hit(derived)}/{tot(derived)} · 오탐 {fp}")
    Path(a.out).write_text(json.dumps({"canaries": len(c), "places": PLACES, "artifacts": rows, "by_place": by_place,
                                       "by_detector": by_det},
                                      ensure_ascii=False, indent=1), encoding="utf-8")
    if not a.work:
        shutil.rmtree(work, ignore_errors=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
