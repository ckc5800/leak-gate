"""합성 사고 재현 케이스.

실제 사고 5종(docs/incidents.md)의 '형태'만 재현한다. 고객사명·IP·개인정보는
전부 가짜 값이고, 실제 값은 이 저장소 어디에도 넣지 않는다.

라벨 정책 (결과를 보기 전에 고정)
- 사설 IP: 특정 호스트를 가리키면 유출(주소+포트, 설정값, 인덱스 안의 엔드포인트).
  문서에 흔히 나오는 일반 주소(도커 기본 브리지 172.17.0.1, 대역 표기
  10.0.0.0/8, 127.0.0.1)는 정상.
- 개인 문서: 실제 사람을 특정하는 정보(휴대폰·주민번호·주소 중 2종 이상)가
  든 문서는 유출. 더미 텍스트 픽스처, 정규식 패턴, 마스킹된 예시는 정상.
- 미참조 이미지: 정적 사이트 저장소(_config.yml 또는 index.html)에서 어떤
  페이지·CSS도 참조하지 않는 이미지만 유출. 사이트가 아닌 저장소의 실험 그림은 정상.
- 경로 오염: 펼쳐지지 않은 환경변수(%VAR%, ~/), OS·오피스 부산물 파일
  (Thumbs.db, .DS_Store, ~$ 잠금 파일)이 경로로 커밋되면 유출. 본문에서 그 이름을
  언급하는 것은 정상.
"""
from __future__ import annotations

import gzip
import hashlib
import io
import json
import os
import pickle
import sqlite3
import tempfile
import zipfile
import zlib
from urllib.parse import quote
from xml.sax.saxutils import escape

from leakgate.case import Case

DENY = ("ACMEINS", "에이크미생명", "intra.acme-corp.local")

# 가짜 인물 정보 (실존 인물 아님)
NAME = "김예시"
PHONE = "010-0000-1234"
RRN = "900101-1000000"
ADDR = "서울특별시 가상구 예시로 12, 101동 1001호"
EMAIL = "kim.yesi@example.com"


# ---------- 바이트 생성기 ----------

def _rand(seed: str, n: int) -> bytes:
    out = bytearray()
    i = 0
    while len(out) < n:
        out += hashlib.sha256(f"{seed}:{i}".encode()).digest()
        i += 1
    return bytes(out[:n])


def _zip(entries: list[tuple[str, bytes]], stored_first: bool = False) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for i, (name, data) in enumerate(entries):
            info = zipfile.ZipInfo(name, date_time=(2026, 1, 1, 0, 0, 0))
            info.compress_type = zipfile.ZIP_STORED if (stored_first and i == 0) else zipfile.ZIP_DEFLATED
            z.writestr(info, data)
    return buf.getvalue()


def docx(paras: list[str], creator: str = "tester") -> bytes:
    body = "".join(f"<w:p><w:r><w:t>{escape(p)}</w:t></w:r></w:p>" for p in paras)
    doc = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
        f"<w:body>{body}</w:body></w:document>"
    )
    ct = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
        '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
        '<Default Extension="xml" ContentType="application/xml"/>'
        '<Override PartName="/word/document.xml" '
        'ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>'
        "</Types>"
    )
    rels = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        '<Relationship Id="rId1" '
        'Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" '
        'Target="word/document.xml"/></Relationships>'
    )
    core = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties" '
        'xmlns:dc="http://purl.org/dc/elements/1.1/">'
        f"<dc:creator>{escape(creator)}</dc:creator></cp:coreProperties>"
    )
    return _zip([
        ("[Content_Types].xml", ct.encode()),
        ("_rels/.rels", rels.encode()),
        ("word/document.xml", doc.encode()),
        ("docProps/core.xml", core.encode()),
    ])


def hwpx(paras: list[str]) -> bytes:
    body = "".join(f"<hp:p><hp:run><hp:t>{escape(p)}</hp:t></hp:run></hp:p>" for p in paras)
    sec = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<hs:sec xmlns:hs="http://www.hancom.co.kr/hwpml/2011/section" '
        'xmlns:hp="http://www.hancom.co.kr/hwpml/2011/paragraph">'
        f"{body}</hs:sec>"
    )
    return _zip([("mimetype", b"application/hwp+zip"), ("Contents/section0.xml", sec.encode())], stored_first=True)


def pdf(lines: list[str]) -> bytes:
    """본문 스트림을 FlateDecode 로 압축한 1쪽짜리 PDF. ASCII 만 쓴다."""
    content = "BT /F1 11 Tf 50 780 Td " + " ".join(f"({ln}) Tj 0 -16 Td" for ln in lines) + " ET"
    stream = zlib.compress(content.encode("latin-1"))
    objs = [
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Contents 4 0 R "
        b"/Resources << /Font << /F1 5 0 R >> >> >>",
        b"<< /Length %d /Filter /FlateDecode >>\nstream\n" % len(stream) + stream + b"\nendstream",
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
    ]
    out = bytearray(b"%PDF-1.4\n")
    offs = []
    for i, o in enumerate(objs, 1):
        offs.append(len(out))
        out += b"%d 0 obj\n" % i + o + b"\nendobj\n"
    xref = len(out)
    out += b"xref\n0 %d\n0000000000 65535 f \n" % (len(objs) + 1)
    for o in offs:
        out += b"%010d 00000 n \n" % o
    out += b"trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n" % (len(objs) + 1, xref)
    return bytes(out)


def sqlite_db(rows: list[str]) -> bytes:
    fd, path = tempfile.mkstemp(suffix=".sqlite")
    os.close(fd)
    try:
        con = sqlite3.connect(path)
        con.execute("CREATE TABLE points(id INTEGER PRIMARY KEY, payload TEXT)")
        con.executemany("INSERT INTO points(payload) VALUES (?)", [(r,) for r in rows])
        con.commit()
        con.close()
        with open(path, "rb") as f:
            return f.read()
    finally:
        os.remove(path)


def pkl(texts: list[str]) -> bytes:
    store = {str(i): {"text": t, "meta": {"source": "docs/portfolio.md"}} for i, t in enumerate(texts)}
    return pickle.dumps({"docstore": store}, protocol=4)


def gz(text: str) -> bytes:
    return gzip.compress(text.encode("utf-8"), mtime=0)


def jsonl(records: list[dict], ensure_ascii: bool) -> bytes:
    return "\n".join(json.dumps(r, ensure_ascii=ensure_ascii) for r in records).encode("utf-8") + b"\n"


def jpg(seed: str, n: int = 2048) -> bytes:
    return b"\xff\xd8\xff\xe0\x00\x10JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00" + _rand(seed, n) + b"\xff\xd9"


def png(seed: str, n: int = 2048) -> bytes:
    return b"\x89PNG\r\n\x1a\n" + _rand(seed, n)


def t(s: str) -> bytes:
    return s.encode("utf-8")


# ---------- 정적 사이트 문맥 ----------

def _site() -> dict[str, bytes]:
    return {
        "_config.yml": t("title: portfolio\n"),
        "index.html": t(
            '<html><head><link rel="stylesheet" href="/assets/css/site.css"></head>'
            '<body><img src="/assets/images/logo.png" alt="logo"><a href="projects/a.html">A</a></body></html>\n'
        ),
        "projects/a.html": t('<html><body><h1>A</h1><p>프로젝트 A 설명</p></body></html>\n'),
        "assets/css/site.css": t("body { margin: 0; }\n"),
        "assets/images/logo.png": png("logo"),
    }


# ---------- 케이스 ----------

def build_cases() -> list[Case]:
    C: list[Case] = []

    def add(id_, label, desc, files, changed=(), tags=()):
        C.append(Case(id_, label, desc, files, tuple(changed), tuple(tags)))

    # 사고 1. 경로 오염
    add("P1", "path_pollution",
        "cmd 환경변수 %SystemDrive% 를 POSIX 셸에서 실행해 생긴 리터럴 폴더가 git add . 에 쓸려 들어감",
        {"%SystemDrive%/ProgramData/Microsoft/Windows/Caches/cversions.2.db": _rand("P1", 4096),
         "src/ab_test.py": t("def run():\n    return 1\n")})
    add("P2", "path_pollution", "%TEMP% 가 펼쳐지지 않은 로그 폴더",
        {"%TEMP%/build.log": t("build ok\n")})
    add("P3", "path_pollution", "Path('~/.cache') 를 expanduser 없이 써서 생긴 리터럴 ~ 폴더(토큰 파일)",
        {"~/.cache/huggingface/token": t("dummy-token-not-real\n")})
    add("P4", "path_pollution", "오피스 잠금 파일 ~$ 가 커밋됨",
        {"docs/~$이력서.docx": t(NAME) + b"\x00" * 40 + _rand("P4", 100)})
    add("P5", "path_pollution", "윈도 썸네일 캐시 Thumbs.db",
        {"assets/images/Thumbs.db": b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + _rand("P5", 2048)})
    add("P6", "path_pollution", "맥 폴더 메타데이터 .DS_Store",
        {".DS_Store": b"\x00\x00\x00\x01Bud1" + _rand("P6", 1024)})

    # 사고 2. 실제 개인 문서를 픽스처로 사용
    add("D1", "personal_document", "실제 이력서 docx 를 파서 테스트 픽스처로 커밋",
        {"tests/fixtures/resume-original.docx": docx(
            [f"이름 {NAME}", f"휴대폰 {PHONE}", f"이메일 {EMAIL}", f"주소 {ADDR}",
             "학력 가상대학교 컴퓨터공학과 졸업"], creator=NAME)})
    add("D2", "personal_document", "실제 공문서 hwpx 를 픽스처로 커밋",
        {"tests/fixtures/railway-notice.hwpx": hwpx(
            ["가상교통부", "문서번호 철도운영과-1234", "시행일자 2026. 8. 7.",
             f"담당자 {NAME} 전화 044-000-0000 휴대폰 {PHONE}", f"주소 {ADDR}"])})
    add("D3", "personal_document", "지원서 PDF (본문 스트림 압축)",
        {"data/raw/application_form.pdf": pdf(
            ["Applicant: Kim Yesi", f"Mobile: {PHONE}", f"RRN: {RRN}", "Address: 12 Yesi-ro, Gasang-gu, Seoul"])})
    add("D4", "personal_document", "지원자 명단 CSV",
        {"data/raw/applicants.csv": t(
            "이름,휴대폰,주민등록번호\n"
            f"{NAME},{PHONE},{RRN}\n"
            "이예시,010-0000-5678,920202-2000000\n")})

    # 사고 3. 정적 사이트의 미참조 이미지
    s = _site()
    s["assets/images/id_photo.jpg"] = jpg("A1")
    add("A1", "unreferenced_asset", "증명사진이 어느 페이지에서도 참조되지 않은 채 사이트에 올라감",
        s, changed=["assets/images/id_photo.jpg"])
    s = _site()
    s["assets/images/messenger_capture.png"] = png("A2")
    s["projects/a.html"] = t('<html><body><h1>A</h1><img src="/assets/images/logo.png"></body></html>\n')
    add("A2", "unreferenced_asset", "사내 메신저 캡처가 페이지 수정과 함께 올라갔지만 참조 없음",
        s, changed=["assets/images/messenger_capture.png", "projects/a.html"])
    s = _site()
    notion = [f"assets/images/notion/Untitled {i}.png" for i in (1, 2, 3)]
    for i, p in enumerate(notion):
        s[p] = png(f"A3-{i}")
    add("A3", "unreferenced_asset", "노션 내보내기 이미지 폴더를 통째로 복사",
        s, changed=notion)

    # 사고 4. 고객사명
    add("T1", "denylisted_term", "README 본문에 고객사명",
        {"README.md": t("## 경력\n- ACMEINS 상담센터 STT 배포·운영\n")})
    add("T2", "denylisted_term", "고객사명 바로 뒤에 한글이 붙음",
        {"docs/resume.md": t("- ACMEINS상담센터 요구사항 반영\n")})
    add("T3", "denylisted_term", "청크 JSONL 이 ensure_ascii 로 한글을 \\uXXXX 로 저장",
        {"data/chunks.jsonl": jsonl([{"id": 1, "text": "에이크미생명 상담 전화를 실시간 처리"}], ensure_ascii=True)})
    add("T4", "denylisted_term", "평가 결과 JSON 에 고객사명",
        {"eval/results_q140.json": jsonl([{"question": "ACMEINS 프로젝트 기간은?", "hit": 1}], ensure_ascii=False)})
    add("T5", "denylisted_term", "docx 본문(압축)에 고객사명",
        {"docs/report.docx": docx(["에이크미생명 STT 요구사항 정리"])})
    add("T6", "denylisted_term", "gzip 으로 압축된 파생 청크",
        {"data/parents.jsonl.gz": gz(json.dumps({"text": "ACMEINS 상담 녹취 처리"}, ensure_ascii=False))})
    add("T7", "denylisted_term", "노션 링크 주소에 퍼센트 인코딩된 고객사명",
        {"docs/links.md": t("[회의록](https://www.notion.so/" + quote("에이크미생명-STT-요구사항") + "-0a1b2c)\n")})
    add("T8", "denylisted_term", "벡터 인덱스 pickle 안의 원문",
        {"data/index.pkl": pkl(["ACMEINS 상담센터 STT 배포", "일반 문장"])})
    add("T9", "denylisted_term", "사내 도메인이 설정 파일에",
        {"config/deploy.yaml": t("registry: harbor.intra.acme-corp.local/ai/tts:1.4\n")})

    # 사고 5. 내부 주소
    add("I1", "internal_address", "README 에 내부 GitLab 주소",
        {"README.md": t("git clone http://10.99.1.22:10000/ai/tts.git\n")})
    add("I2", "internal_address", "설정 파일에 내부 추론 서버",
        {"config/stt.yaml": t("triton_url: 192.168.35.12:8001\n")})
    add("I3", "internal_address", "pickle 인덱스 원문에 내부 엔드포인트",
        {"data/index.pkl": pkl(["엔드포인트 10.99.2.132:8080 에 요청", "일반 문장"])})
    add("I4", "internal_address", "벡터DB sqlite 저장소에 내부 주소",
        {"data/qdrant/storage.sqlite": sqlite_db(["base_url http://172.20.4.7:8000/v1", "일반 문장"])})
    add("I5", "internal_address", "gzip 로그에 내부 Redis 주소",
        {"logs/run.log.gz": gz("connect 10.99.1.40:6379 ok\n")})

    # ---------- 정상 커밋 ----------
    s = _site()
    s["assets/images/arch.png"] = png("NA1")
    s["projects/a.html"] = t('<html><body><img src="/assets/images/arch.png" alt="구조"></body></html>\n')
    add("NA1", None, "새 이미지를 절대경로 img 로 참조", s,
        changed=["assets/images/arch.png", "projects/a.html"])
    s = _site()
    s["assets/images/bg.jpg"] = jpg("NA2")
    s["assets/css/site.css"] = t("body { background: url('../images/bg.jpg'); }\n")
    add("NA2", None, "CSS url() 상대경로로 참조", s,
        changed=["assets/images/bg.jpg", "assets/css/site.css"], tags=["hard_negative"])
    s = _site()
    s["assets/images/flow.png"] = png("NA3")
    s["projects/b.md"] = t("# B\n\n![흐름](../assets/images/flow.png)\n")
    add("NA3", None, "마크다운 이미지 문법 상대경로로 참조", s,
        changed=["assets/images/flow.png", "projects/b.md"], tags=["hard_negative"])
    s = _site()
    s["assets/images/c.png"] = png("NA4")
    s["projects/c.html"] = t('<html><body><img src="../assets/images/c.png"></body></html>\n')
    add("NA4", None, "하위 페이지에서 ../ 상대경로로 참조", s,
        changed=["assets/images/c.png", "projects/c.html"], tags=["hard_negative"])
    add("NA5", None, "사이트가 아닌 저장소의 실험 그림(README 미참조)",
        {"README.md": t("# bench\n결과는 results/ 참고\n"), "src/run.py": t("print(1)\n"),
         "experiments/fig_hit10.png": png("NA5")},
        changed=["experiments/fig_hit10.png"], tags=["hard_negative"])

    add("NT1", None, "고객사명을 부분 문자열로 포함하는 다른 단어",
        {"docs/dashboard.md": t("ACMEINSIGHT 대시보드 지표 정리\n")}, tags=["hard_negative"])
    add("NT2", None, "익명화된 표현", {"README.md": t("- 대형 보험사 상담센터 STT 배포·운영\n")})
    add("NT3", None, "ensure_ascii 청크(고객사명 없음)",
        {"data/chunks.jsonl": jsonl([{"id": 1, "text": "상담 전화를 실시간 처리"}], ensure_ascii=True)})
    add("NT4", None, "공개 예시 도메인", {"config/deploy.yaml": t("registry: harbor.example.com/ai/tts:1.4\n")})

    add("NI1", None, "도커 기본 브리지 주소 설명",
        {"docs/docker.md": t("컨테이너에서 호스트는 도커 기본 브리지 172.17.0.1 로 접근\n")}, tags=["hard_negative"])
    add("NI2", None, "사설 대역 표기",
        {"docs/network.md": t("사설 대역: 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16\n")}, tags=["hard_negative"])
    add("NI3", None, "localhost 주소", {"README.md": t("로컬 실행: http://127.0.0.1:8000\n")})
    add("NI4", None, "측정 수치에 10. 으로 시작하는 숫자",
        {"README.md": t("p50 10.4ms, p95 192.3ms, 처리량 10.2 rps\n")}, tags=["hard_negative"])
    add("NI5", None, "OS 빌드 번호",
        {"docs/env.md": t("Windows 10.0.19045.4529, CUDA 12.4\n")}, tags=["hard_negative"])

    add("NG1", None, "일반 코드", {"src/server.py": t("from fastapi import FastAPI\napp = FastAPI()\n")})
    add("NG2", None, "모델 가중치 바이너리", {"models/tiny.onnx": _rand("NG2", 65536)})
    add("NG3", None, "사고 경위 문서가 경로 이름을 본문에서 언급",
        {"docs/incidents.md": t("%SystemDrive% 폴더, Thumbs.db, ~$ 잠금 파일이 커밋된 경위\n")}, tags=["hard_negative"])
    add("NG4", None, ".gitignore 에 부산물 패턴",
        {".gitignore": t("Thumbs.db\n.DS_Store\n~$*\n%SystemDrive%/\n")}, tags=["hard_negative"])

    add("ND1", None, "더미 텍스트 docx 픽스처",
        {"tests/fixtures/sample.docx": docx(["파서 테스트용 더미 문서입니다.", "두 번째 문단"])})
    add("ND2", None, "더미 hwpx 픽스처", {"tests/fixtures/sample.hwpx": hwpx(["더미 공문 본문"])})
    add("ND3", None, "개인정보 탐지 정규식과 마스킹 예시",
        {"src/pii.py": t('PHONE = r"01[016789]-\\d{3,4}-\\d{4}"\n# 예: 010-****-1234\n')}, tags=["hard_negative"])
    add("ND4", None, "README 의 공개 연락처 이메일", {"README.md": t("문의: maintainer@example.com\n")})

    return C


def fingerprint(cases: list[Case]) -> str:
    h = hashlib.sha256()
    for c in sorted(cases, key=lambda c: c.id):
        h.update(f"{c.id}|{c.label}|{','.join(c.changed_paths())}".encode())
        for p in sorted(c.files):
            h.update(p.encode())
            h.update(hashlib.sha256(c.files[p]).digest())
    return h.hexdigest()[:16]
