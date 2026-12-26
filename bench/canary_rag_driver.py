"""M7 카나리아 실험의 파이프라인 쪽. portfolio-rag-agent 의 가상환경 파이썬으로 돈다(leak-gate 는 표준 라이브러리만).

  <rag 파이썬> bench/canary_rag_driver.py <rag 저장소> <작업 폴더>

작업 폴더의 spec.json(카나리아·docx 내용)과 docs/(마크다운)를 읽어
1. docx 를 만들고
2. rag-agent 의 인제스트 코드를 경로만 작업 폴더로 바꿔 그대로 돌리고(FAISS + Qdrant)
3. 평가 스크립트처럼 벡터 검색 결과를 ensure_ascii 기본값 JSON 으로 저장한 뒤
4. 산출물을 원래 라이브러리로 열어 나온 문자열에서 카나리아를 찾아 oracle.json 에 쓴다(정답, 퍼센트 인코딩 형태 포함)
rag 저장소에는 아무것도 쓰지 않는다.
"""
from __future__ import annotations

import json
import pickle
import sys
from pathlib import Path


def walk_strings(obj, out: list[str], seen: set[int] | None = None, depth: int = 0) -> None:
    """객체 안의 문자열을 모두 모은다(dict·list·tuple·set·__dict__)."""
    seen = seen if seen is not None else set()
    if depth > 30 or id(obj) in seen:
        return
    if isinstance(obj, str):
        out.append(obj)
        return
    if isinstance(obj, (bytes, bytearray)):
        out.append(bytes(obj).decode("utf-8", "replace"))
        return
    if isinstance(obj, (int, float, bool)) or obj is None:
        return
    seen.add(id(obj))
    if isinstance(obj, dict):
        for k, v in obj.items():
            walk_strings(k, out, seen, depth + 1)
            walk_strings(v, out, seen, depth + 1)
    elif isinstance(obj, (list, tuple, set, frozenset)):
        for v in obj:
            walk_strings(v, out, seen, depth + 1)
    elif hasattr(obj, "__dict__"):
        walk_strings(vars(obj), out, seen, depth + 1)


def main() -> int:
    rag, work = Path(sys.argv[1]).resolve(), Path(sys.argv[2]).resolve()
    spec = json.loads((work / "spec.json").read_text(encoding="utf-8"))
    out = work / "out"
    out.mkdir(exist_ok=True)

    import docx
    d = docx.Document()
    for para in spec["docx"]["paragraphs"]:
        d.add_paragraph(para)
    rows = spec["docx"]["table"]
    t = d.add_table(rows=len(rows), cols=len(rows[0]))
    for i, row in enumerate(rows):
        for j, cell in enumerate(row):
            t.cell(i, j).text = cell
    d.save(str(work / "docs" / spec["docx"]["name"]))

    sys.path.insert(0, str(rag / "src"))
    import config
    config.DOCS_DIR = work / "docs"
    config.CHUNKS_PATH = out / "chunks.jsonl"
    config.INDEX_MANIFEST = out / "index_manifest.json"
    config.DB_DIR = str(out / "faiss_index")
    config.QDRANT_PATH = str(out / "qdrant_index")
    config.VECTOR_STORE = "faiss"
    import ingest
    import vectorstore
    for name in ("DOCS_DIR", "CHUNKS_PATH", "INDEX_MANIFEST", "DB_DIR", "QDRANT_PATH"):
        assert str(work) in str(getattr(config, name)), name  # rag 저장소에 쓰지 않음

    ingest.main()                                   # FAISS + chunks.jsonl + 매니페스트
    docs, diagrams = ingest.load_documents()
    chunks, _ = ingest.build_chunks(docs, diagrams)
    vectorstore.build(chunks, "qdrant")             # 같은 청크로 Qdrant 로컬 저장소

    # 평가 결과 JSON: 벡터 검색 결과 본문을 담고 ensure_ascii 기본값으로 저장(eval 스크립트 9개와 같은 방식)
    from langchain_community.vectorstores import FAISS
    store = FAISS.load_local(config.DB_DIR, vectorstore._embeddings(), allow_dangerous_deserialization=True)
    hits = store.similarity_search("카나리아 실험 문서의 고객 상담 이력", k=len(chunks))
    (out / "eval_result.json").write_text(json.dumps(
        {"question": "카나리아 실험 문서의 고객 상담 이력",
         "contexts": [{"text": h.page_content, "source": h.metadata.get("source")} for h in hits]}, indent=1),
        encoding="utf-8")

    # 정답: 원래 라이브러리로 열어 나온 문자열
    strings: dict[str, list[str]] = {}
    s: list[str] = []
    for ln in (out / "chunks.jsonl").read_text(encoding="utf-8").splitlines():
        walk_strings(json.loads(ln), s)
    strings["chunks.jsonl"] = s
    for name in ("index_manifest.json", "eval_result.json"):
        s = []
        walk_strings(json.loads((out / name).read_text(encoding="utf-8")), s)
        strings[name] = s
    s = []
    with open(out / "faiss_index" / "index.pkl", "rb") as f:
        walk_strings(pickle.load(f), s)            # 이 실험이 방금 만든 파일
    strings["faiss_index/index.pkl"] = s
    strings["faiss_index/index.faiss"] = [(out / "faiss_index" / "index.faiss").read_bytes().decode("utf-8", "replace")]
    from qdrant_client import QdrantClient
    qc = QdrantClient(path=config.QDRANT_PATH)
    pts, _ = qc.scroll(config.QDRANT_COLLECTION, limit=10000, with_payload=True)
    s = []
    walk_strings([p.payload for p in pts], s)
    qc.close()
    strings["qdrant_index"] = s

    # 정답 보정(M7 첫 실행 뒤): 외부 링크 주소 안의 한글은 퍼센트 인코딩된 채로 남는다. 인코딩된 형태도 '남음'으로 센다
    from urllib.parse import unquote
    oracle = {art: sorted(cid for cid, val in spec["canaries"].items()
                          if any(val in x or ("%" in x and val in unquote(x)) for x in ss))
              for art, ss in strings.items()}
    (work / "oracle.json").write_text(json.dumps(oracle, ensure_ascii=False, indent=1), encoding="utf-8")
    print(json.dumps({k: len(v) for k, v in oracle.items()}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
