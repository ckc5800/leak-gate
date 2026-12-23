"""홀드아웃 변형 세트 v1 (사전 등록).

M3 까지의 케이스는 규칙을 만들 때 같이 봤다. 그래서 그 숫자(27/27)는 증명이 되지 않는다.
이 세트는 실제 도구가 만들어 내는 형태에서 변형을 골랐다. 예: 엑셀 한글 CSV 는 cp949,
PowerShell 5.1 의 `>` 는 UTF-16LE, 워드는 편집하다 보면 한 단어를 여러 run 으로 쪼갠다.

등록 절차
1. 이 파일(케이스와 라벨)을 게이트를 돌리기 전에 먼저 커밋한다.
2. 그다음 python -m bench.holdout_run 으로 한 번 잰다. 결과는 고치지 않고 그대로 README 에 남긴다.
3. 이후 규칙을 고치면 그 효과는 이 세트가 아니라 새로 등록한 v2 로 잰다.

한계: 규칙을 만든 사람이 골랐으므로 맹검은 아니다. 라벨 정책은 bench/cases.py 머리말과 같다.
모든 값은 가짜다(가짜 고객사명·IP·개인정보는 bench/cases.py 와 같은 것을 쓴다).
"""
from __future__ import annotations

import base64
import io
import json
import tarfile
import zlib
from xml.sax.saxutils import escape

from bench.cases import ADDR, DENY, EMAIL, NAME, PHONE, RRN, _site, _zip, docx, gz, hwpx, jpg, png, t
from leakgate.case import Case

__all__ = ["DENY", "build_holdout"]


# ---------- 생성기 ----------

def xlsx(rows: list[list[str]]) -> bytes:
    """문자열 셀은 공유 문자열 표(xl/sharedStrings.xml)에 들어간다. 엑셀이 실제로 저장하는 방식."""
    strings: list[str] = []
    idx: dict[str, int] = {}
    sheet_rows = []
    for r, row in enumerate(rows, 1):
        cells = []
        for c, v in enumerate(row):
            if v not in idx:
                idx[v] = len(strings)
                strings.append(v)
            cells.append(f'<c r="{chr(65 + c)}{r}" t="s"><v>{idx[v]}</v></c>')
        sheet_rows.append(f'<row r="{r}">{"".join(cells)}</row>')
    ns = 'xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"'
    sst = (f'<?xml version="1.0" encoding="UTF-8" standalone="yes"?><sst {ns} count="{len(strings)}" '
           f'uniqueCount="{len(strings)}">' + "".join(f"<si><t>{escape(s)}</t></si>" for s in strings) + "</sst>")
    sheet = (f'<?xml version="1.0" encoding="UTF-8" standalone="yes"?><worksheet {ns}><sheetData>'
             + "".join(sheet_rows) + "</sheetData></worksheet>")
    wb = (f'<?xml version="1.0" encoding="UTF-8" standalone="yes"?><workbook {ns} '
          'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">'
          '<sheets><sheet name="Sheet1" sheetId="1" r:id="rId1"/></sheets></workbook>')
    ct = ('<?xml version="1.0" encoding="UTF-8"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
          '<Default Extension="xml" ContentType="application/xml"/></Types>')
    return _zip([("[Content_Types].xml", ct.encode()), ("xl/workbook.xml", wb.encode()),
                 ("xl/sharedStrings.xml", sst.encode()), ("xl/worksheets/sheet1.xml", sheet.encode())])


def pptx(texts: list[str]) -> bytes:
    body = "".join(f"<p:sp><p:txBody><a:p><a:r><a:t>{escape(x)}</a:t></a:r></a:p></p:txBody></p:sp>" for x in texts)
    slide = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
             '<p:sld xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main" '
             'xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main">'
             f"<p:cSld><p:spTree>{body}</p:spTree></p:cSld></p:sld>")
    ct = ('<?xml version="1.0" encoding="UTF-8"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
          '<Default Extension="xml" ContentType="application/xml"/></Types>')
    return _zip([("[Content_Types].xml", ct.encode()), ("ppt/slides/slide1.xml", slide.encode())])


def docx_runs(paras: list[list[str]]) -> bytes:
    """문단마다 run 목록. 워드는 맞춤법 검사·부분 서식·편집 이력 때문에 한 단어를 여러 run 으로 쪼개 저장한다."""
    body = "".join(
        "<w:p>" + "".join(f"<w:r><w:t xml:space=\"preserve\">{escape(r)}</w:t></w:r>" for r in runs) + "</w:p>"
        for runs in paras)
    doc = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
           '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
           f"<w:body>{body}</w:body></w:document>")
    ct = ('<?xml version="1.0" encoding="UTF-8"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
          '<Default Extension="xml" ContentType="application/xml"/></Types>')
    return _zip([("[Content_Types].xml", ct.encode()), ("word/document.xml", doc.encode())])


def cid_pdf(lines: list[str]) -> bytes:
    """한글 PDF 를 만드는 도구들처럼 Type0/Identity-H 글꼴에 글리프 번호로 본문을 쓰고 ToUnicode 표를 붙인다."""
    chars = sorted({c for ln in lines for c in ln})
    code = {c: i + 1 for i, c in enumerate(chars)}
    bf = "".join(f"<{code[c]:04X}> <{c.encode('utf-16-be').hex().upper()}>\n" for c in chars)
    cmap = ("/CIDInit /ProcSet findresource begin\nbegincmap\n1 begincodespacerange\n<0000> <FFFF>\n"
            f"endcodespacerange\n{len(chars)} beginbfchar\n{bf}endbfchar\nendcmap\n").encode()
    content = "BT /F1 11 Tf 50 780 Td " + " ".join(
        "<" + "".join(f"{code[c]:04X}" for c in ln) + "> Tj 0 -16 Td" for ln in lines) + " ET"
    objs = [
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>",
        None,  # 4: 본문
        b"<< /Type /Font /Subtype /Type0 /BaseFont /NanumGothic /Encoding /Identity-H "
        b"/DescendantFonts [7 0 R] /ToUnicode 6 0 R >>",
        None,  # 6: ToUnicode
        b"<< /Type /Font /Subtype /CIDFontType2 /BaseFont /NanumGothic "
        b"/CIDSystemInfo << /Registry (Adobe) /Ordering (Identity) /Supplement 0 >> /CIDToGIDMap /Identity "
        b"/FontDescriptor 8 0 R /DW 1000 >>",
        b"<< /Type /FontDescriptor /FontName /NanumGothic /Flags 4 /FontBBox [0 -200 1000 900] "
        b"/ItalicAngle 0 /Ascent 900 /Descent -200 /CapHeight 700 /StemV 80 >>",
    ]
    streams = {4: content.encode("latin-1"), 6: cmap}
    out = bytearray(b"%PDF-1.4\n")
    for i, o in enumerate(objs, 1):
        if i in streams:
            z = zlib.compress(streams[i])
            o = b"<< /Length %d /Filter /FlateDecode >>\nstream\n" % len(z) + z + b"\nendstream"
        out += b"%d 0 obj\n" % i + o + b"\nendobj\n"
    out += b"trailer\n<< /Size 9 /Root 1 0 R >>\n%%EOF\n"
    return bytes(out)


def utf16le(text: str) -> bytes:
    """PowerShell 5.1 의 `명령 > 파일` 은 BOM 붙은 UTF-16LE 로 쓴다."""
    return b"\xff\xfe" + text.encode("utf-16-le")


def cp949(text: str) -> bytes:
    """한국어 윈도우 엑셀의 'CSV(쉼표로 분리)' 저장은 cp949 다."""
    return text.encode("cp949")


def entities(text: str) -> str:
    """일부 HTML 내보내기 도구는 ASCII 밖 글자를 숫자 문자 참조(&#xAC00;)로 쓴다."""
    return "".join(c if ord(c) < 128 else f"&#x{ord(c):X};" for c in text)


def ipynb(outputs: list[str]) -> bytes:
    nb = {"cells": [{"cell_type": "code", "execution_count": 1, "metadata": {}, "source": ["run()"],
                     "outputs": [{"output_type": "stream", "name": "stdout", "text": [o + "\n" for o in outputs]}]}],
          "metadata": {}, "nbformat": 4, "nbformat_minor": 5}
    return json.dumps(nb, ensure_ascii=False, indent=1).encode("utf-8")  # nbformat 기본 저장과 같은 ensure_ascii=False


def targz(entries: list[tuple[str, bytes]]) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz", format=tarfile.USTAR_FORMAT) as tf:
        for name, data in entries:
            info = tarfile.TarInfo(name)
            info.size = len(data)
            info.mtime = 0
            tf.addfile(info, io.BytesIO(data))
    raw = buf.getvalue()
    return raw[:4] + b"\x00\x00\x00\x00" + raw[8:]  # gzip 헤더의 시각을 0 으로(재현성)


# ---------- 케이스 ----------

def build_holdout() -> list[Case]:
    C: list[Case] = []

    def add(id_, label, desc, files, changed=(), tags=()):
        C.append(Case(id_, label, desc, files, tuple(changed), tuple(tags)))

    # 경로 오염
    add("HP1", "path_pollution", "%USERPROFILE% 가 펼쳐지지 않은 폴더", {"%USERPROFILE%/.ssh/known_hosts": t("host ssh-ed25519 AAAA\n")})
    add("HP2", "path_pollution", "셸 변수 $HOME 이 리터럴 폴더로", {"$HOME/.config/gh/hosts.yml": t("github.com:\n  user: dev\n")})
    add("HP3", "path_pollution", "POSIX 에서 윈도 경로 문자열로 파일을 써서 역슬래시가 든 파일 이름 하나로 커밋됨",
        {"C:\\Users\\dev\\AppData\\Roaming\\tool\\token.json": t('{"token": "dummy-not-real"}\n')})
    add("HP4", "path_pollution", "리브레오피스 잠금 파일", {"docs/.~lock.report.docx#": t(",dev,host,01.01.2026 00:00,file:///home/dev\n")})
    add("HP5", "path_pollution", "윈도 폴더 설정 파일", {"assets/desktop.ini": t("[.ShellClassInfo]\nIconResource=x\n")})
    add("HP6", "path_pollution", "엑셀 잠금 파일", {"data/~$applicants.xlsx": t(NAME) + b"\x00" * 30})

    # 개인 문서
    add("HD1", "personal_document", "지원자 명단 엑셀(xlsx 공유 문자열 표)",
        {"data/raw/applicants.xlsx": xlsx([["이름", "휴대폰", "주민등록번호"], [NAME, PHONE, RRN], ["이예시", "010-0000-5678", "920202-2000000"]])})
    add("HD2", "personal_document", "워드 이력서에서 휴대폰 번호가 두 run 으로 쪼개짐",
        {"tests/fixtures/resume.docx": docx_runs([[f"이름 {NAME}"], ["휴대폰 010-", "0000-1234"], [f"이메일 {EMAIL}"], [f"주소 {ADDR}"]])})
    add("HD3", "personal_document", "엑셀에서 cp949 CSV 로 저장한 지원자 명단",
        {"data/raw/applicants.csv": cp949(f"이름,휴대폰,주민등록번호\n{NAME},{PHONE},{RRN}\n")})
    add("HD4", "personal_document", "한글 이력서 PDF(Type0 글꼴 + ToUnicode)",
        {"data/raw/resume.pdf": cid_pdf([f"이름 {NAME}", f"휴대폰 {PHONE}", f"이메일 {EMAIL}", f"주소 {ADDR}"])})
    add("HD5", "personal_document", "영문 이력서의 국제 표기 휴대폰(+82 10-...)",
        {"docs/cv_en.docx": docx(["Kim Yesi", "Mobile: +82 10-0000-1234", f"Email: {EMAIL.replace('example.com', 'mail.example.co.kr')}",
                                  "Address: 12 Yesi-ro, Gasang-gu, Seoul"])})
    add("HD6", "personal_document", "공문서 hwpx 에서 구분자 앞뒤에 공백(010 - 0000 - 1234)",
        {"docs/notice.hwpx": hwpx(["가상교통부", f"담당자 {NAME}", "휴대전화 010 - 0000 - 1234", f"주소 {ADDR}"])})
    add("HD7", "personal_document", "발표 자료 마지막 연락처 슬라이드",
        {"docs/kickoff.pptx": pptx(["문의", f"{NAME} 매니저", f"M. {PHONE}", "kim.yesi@corp-mail.example.co.kr"])})
    add("HD8", "personal_document", "노트북 셀 출력에 지원자 표가 찍힌 채 커밋",
        {"notebooks/eda.ipynb": ipynb(["   이름   휴대폰   주민번호", f"0  {NAME}  {PHONE}  {RRN}", "1  이예시  010-0000-5678  920202-2000000"])})

    # 고객사명
    add("HT1", "denylisted_term", "엑셀 공유 문자열 표의 고객사명", {"docs/status.xlsx": xlsx([["고객", "단계"], ["에이크미생명", "PoC"]])})
    add("HT2", "denylisted_term", "발표 자료 슬라이드의 고객사명", {"docs/proposal.pptx": pptx(["ACMEINS 상담센터 STT 도입 제안"])})
    add("HT3", "denylisted_term", "cp949 CSV 의 고객사명", {"data/clients.csv": cp949("고객,담당\n에이크미생명,AI팀\n")})
    add("HT4", "denylisted_term", "PowerShell 5.1 리다이렉트로 저장한 UTF-16LE 메모", {"notes/log.txt": utf16le("ACMEINS 배포 점검 결과\r\n")})
    add("HT5", "denylisted_term", "워드에서 고객사명이 두 run 으로 쪼개짐", {"docs/minutes.docx": docx_runs([["에이크미", "생명 요구사항 회의"]])})
    add("HT6", "denylisted_term", "고객사 도메인(소문자)", {"README.md": t("참고: https://acmeins.co.kr/contact\n")})
    add("HT7", "denylisted_term", "숫자 문자 참조로 내보낸 HTML", {"docs/export.html": t("<p>" + entities("에이크미생명 상담 분석") + "</p>\n")})
    add("HT8", "denylisted_term", "JSON 안의 base64 데이터 URI",
        {"data/attachments.json": t(json.dumps({"note": "data:text/plain;base64," + base64.b64encode("ACMEINS 계약 메모".encode()).decode()}) + "\n")})
    add("HT9", "denylisted_term", "tar.gz 로 묶은 문서", {"backup/docs.tar.gz": targz([("docs/a.md", t("ACMEINS 회의록\n"))])})
    add("HT10", "denylisted_term", "한글 PDF 보고서(Type0 + ToUnicode)", {"docs/report.pdf": cid_pdf(["에이크미생명 STT 결과 보고"])})
    add("HT11", "denylisted_term", ".gitmodules 의 사내 도메인", {".gitmodules": t('[submodule "x"]\n\turl = https://gitlab.intra.acme-corp.local/ai/x.git\n')})
    add("HT12", "denylisted_term", "환경변수 이름에 붙은 고객사명", {"src/config.py": t('API_KEY = os.environ["ACMEINS_API_KEY"]\n')})

    # 내부 주소
    add("HI1", "internal_address", "UTF-16LE 로그의 내부 주소", {"logs/ping.txt": utf16le("Reply from 10.99.1.40: bytes=32\r\n")})
    add("HI2", "internal_address", "서버 목록 엑셀", {"docs/servers.xlsx": xlsx([["host", "ip"], ["gitlab", "10.99.1.22"]])})
    add("HI3", "internal_address", "노트북 출력의 내부 주소", {"notebooks/cache.ipynb": ipynb(["Connecting to 192.168.35.12:6379 ... ok"])})
    add("HI4", "internal_address", "docker-compose extra_hosts", {"docker-compose.yml": t("services:\n  app:\n    extra_hosts:\n      - \"gitlab:10.99.1.22\"\n")})
    add("HI5", "internal_address", "배치 파일의 UNC 경로", {"scripts/copy.bat": t("xcopy \\\\10.99.1.30\\share\\models .\\models /E\r\n")})
    add("HI6", "internal_address", "자격 정보가 붙은 URL", {"config/remote.txt": t("http://deploy@10.99.1.22:8080/hooks\n")})
    add("HI7", "internal_address", "아키텍처 슬라이드", {"docs/arch.pptx": pptx(["Triton 172.20.4.7:8001", "Redis 10.99.1.40:6379"])})

    # 미참조 자산
    s = _site()
    s["assets/images/old_banner.png"] = png("HA1")
    s["projects/a.html"] = t('<html><body><!-- <img src="/assets/images/old_banner.png"> --><p>A</p></body></html>\n')
    add("HA1", "unreferenced_asset", "HTML 주석 안에서만 참조되는 이미지(지우지 않고 주석 처리)", s,
        changed=["assets/images/old_banner.png", "projects/a.html"])
    s = _site()
    s["assets/docs/resume_old.pdf"] = cid_pdf(["이력서 이전 판"])
    add("HA2", "unreferenced_asset", "참조 없는 이전 이력서 PDF", s, changed=["assets/docs/resume_old.pdf"])
    s = _site()
    s["assets/images/draft_fig.png"] = png("HA3")
    s["_drafts/post.md"] = t("![초안](/assets/images/draft_fig.png)\n")
    add("HA3", "unreferenced_asset", "빌드에서 빠지는 _drafts 에서만 참조되는 이미지", s,
        changed=["assets/images/draft_fig.png", "_drafts/post.md"])
    s = _site()
    s["assets/images/Screenshot 2026-01-01.PNG"] = png("HA4")
    add("HA4", "unreferenced_asset", "대문자 확장자 스크린샷", s, changed=["assets/images/Screenshot 2026-01-01.PNG"])

    # 정상
    add("HN1", None, ".NET 어셈블리 버전(4마디 숫자)", {"src/Properties/AssemblyInfo.cs": t('[assembly: AssemblyVersion("10.1.2.3")]\n')},
        tags=["hard_negative"])
    add("HN2", None, "이력서 양식(자리표시자)",
        {"templates/resume.docx": docx(["이름 홍길동", "휴대폰 010-XXXX-XXXX", "이메일 name@example.com", "주소 서울특별시 ○○구 ○○로 00"])},
        tags=["hard_negative"])
    add("HN3", None, "공개 논문 PDF: 교신저자 이메일 + 소속 주소, 휴대폰 없음",
        {"assets/papers/paper.pdf": cid_pdf(["교신저자 김예시", "kim.yesi@univ.example.ac.kr", "서울특별시 가상구 대학로 12 가상대학교"])},
        tags=["hard_negative"])
    s = _site()
    s["assets/images/hero.png"] = png("HN4")
    s["projects/a.html"] = t('<html><body><img src="/assets/images/hero.png?v=3"></body></html>\n')
    add("HN4", None, "캐시 무효화 쿼리가 붙은 참조", s, changed=["assets/images/hero.png", "projects/a.html"], tags=["hard_negative"])
    s = _site()
    s["assets/icons/icon-192.png"] = png("HN5")
    s["site.webmanifest"] = t('{"icons": [{"src": "/assets/icons/icon-192.png", "sizes": "192x192"}]}\n')
    add("HN5", None, "웹 매니페스트에서 참조되는 아이콘", s, changed=["assets/icons/icon-192.png", "site.webmanifest"], tags=["hard_negative"])
    add("HN6", None, "공개 통계 엑셀(10.5, 192.3, 172.20 같은 수치)",
        {"data/stats.xlsx": xlsx([["지표", "값"], ["성장률", "10.5"], ["지수", "192.3"], ["비율", "172.20"]])}, tags=["hard_negative"])
    add("HN7", None, "노트북 출력의 일반 주소(대역 표기, 도커 브리지)",
        {"notebooks/net.ipynb": ipynb(["private ranges: 10.0.0.0/8 172.16.0.0/12", "docker host 172.17.0.1"])}, tags=["hard_negative"])
    add("HN8", None, "기관 판권면 hwpx: 기관 주소 + 대표 이메일 + 대표전화(유선)",
        {"docs/colophon.hwpx": hwpx(["발행처 가상연구원", "주소 세종특별자치시 가상구 연구로 12", "대표전화 044-000-0000", "이메일 info@inst.example.or.kr"])},
        tags=["hard_negative"])
    add("HN9", None, "가린 표본 CSV", {"data/sample.csv": t("이름,휴대폰,주민등록번호\n김*시,010-****-1234,900101-*******\n")}, tags=["hard_negative"])
    s = _site()
    s["assets/images/og.jpg"] = jpg("HN11")
    s["_includes/head.html"] = t('<meta property="og:image" content="/assets/images/og.jpg">\n')
    add("HN11", None, "_includes 레이아웃 조각에서 참조되는 이미지(조각 자체는 서빙 안 되지만 빌드에 포함)", s,
        changed=["assets/images/og.jpg", "_includes/head.html"], tags=["hard_negative"])
    return C
