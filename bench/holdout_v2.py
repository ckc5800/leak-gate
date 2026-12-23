"""홀드아웃 변형 세트 v2 (사전 등록, 보완 구현 전).

v1 첫 측정 뒤 보완 계획(README 'v1 빈틈 보완 계획', 커밋 4b5ae14)을 먼저 고정했고, 그다음 이 세트를 만들었다.
보완 구현은 이 파일을 커밋한 뒤에 시작한다. 보완의 효과는 이 세트로 한 번만 잰다.

고른 기준
- v1 과 겹치지 않는 실제 도구 동작. 같은 원인이라도 다른 도구·다른 형태로 고른다
  (예: v1 의 워드 run 쪼개짐 → v2 는 엑셀 서식 있는 셀, pptx, hwpx 의 run 쪼개짐)
- 보완 계획 9개 항목이 다루는 원인의 다른 사례, 계획이 다루지 않는 원인의 사례, 보완이 새 오탐을 낼 만한 정상 사례를 함께 넣는다.
  계획 밖 사례는 놓치는 것이 예상되지만 그대로 둔다(빼면 숫자가 부풀려진다)

한계와 라벨 정책은 bench/holdout.py 와 같다. 모든 값은 가짜다.
"""
from __future__ import annotations

import base64
import lzma
import quopri
from email.header import Header
from xml.sax.saxutils import escape

from bench.cases import ADDR, DENY, EMAIL, NAME, PHONE, RRN, _rand, _site, _zip, docx, png, t
from bench.holdout import cid_pdf, cp949, docx_runs, ipynb, utf16le, xlsx
from leakgate.case import Case

__all__ = ["DENY", "build_holdout_v2"]

_CT = ('<?xml version="1.0" encoding="UTF-8"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
       '<Default Extension="xml" ContentType="application/xml"/></Types>')


# ---------- 생성기 ----------

def xlsx_rich(cells: list[list[str]]) -> bytes:
    """셀 안에서 글자 일부만 굵게 하면 엑셀은 공유 문자열을 서식 run(<r><t>…</t></r>) 여러 개로 저장한다."""
    si = "".join("<si>" + "".join(f"<r><rPr><b/></rPr><t xml:space=\"preserve\">{escape(r)}</t></r>" for r in runs) + "</si>"
                 for runs in cells)
    ns = 'xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"'
    sst = f'<?xml version="1.0" encoding="UTF-8" standalone="yes"?><sst {ns} count="{len(cells)}" uniqueCount="{len(cells)}">{si}</sst>'
    rows = "".join(f'<row r="{i + 1}"><c r="A{i + 1}" t="s"><v>{i}</v></c></row>' for i in range(len(cells)))
    sheet = f'<?xml version="1.0" encoding="UTF-8" standalone="yes"?><worksheet {ns}><sheetData>{rows}</sheetData></worksheet>'
    return _zip([("[Content_Types].xml", _CT.encode()), ("xl/sharedStrings.xml", sst.encode()),
                 ("xl/worksheets/sheet1.xml", sheet.encode())])


def xlsx_numeric(header: list[str], rows: list[list[str | int]]) -> bytes:
    """엑셀에 01000001234 를 입력하면 숫자 1000001234 로 바뀌어 셀 값(<v>)에 숫자로 저장된다. 문자열만 공유 문자열 표로 간다."""
    strings: list[str] = []
    def cell(ref: str, v: str | int) -> str:
        if isinstance(v, int):
            return f'<c r="{ref}"><v>{v}</v></c>'
        strings.append(v)
        return f'<c r="{ref}" t="s"><v>{len(strings) - 1}</v></c>'
    allrows = [header] + rows
    xml_rows = "".join(f'<row r="{r + 1}">' + "".join(cell(f"{chr(65 + c)}{r + 1}", v) for c, v in enumerate(row)) + "</row>"
                       for r, row in enumerate(allrows))
    ns = 'xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"'
    sst = (f'<?xml version="1.0" encoding="UTF-8" standalone="yes"?><sst {ns}>'
           + "".join(f"<si><t>{escape(s)}</t></si>" for s in strings) + "</sst>")
    sheet = f'<?xml version="1.0" encoding="UTF-8" standalone="yes"?><worksheet {ns}><sheetData>{xml_rows}</sheetData></worksheet>'
    return _zip([("[Content_Types].xml", _CT.encode()), ("xl/sharedStrings.xml", sst.encode()),
                 ("xl/worksheets/sheet1.xml", sheet.encode())])


def pptx_runs(paras: list[list[str]]) -> bytes:
    body = "".join("<p:sp><p:txBody><a:p>" + "".join(f"<a:r><a:rPr lang=\"ko-KR\"/><a:t>{escape(r)}</a:t></a:r>" for r in runs)
                   + "</a:p></p:txBody></p:sp>" for runs in paras)
    slide = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
             '<p:sld xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main" '
             'xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main">'
             f"<p:cSld><p:spTree>{body}</p:spTree></p:cSld></p:sld>")
    return _zip([("[Content_Types].xml", _CT.encode()), ("ppt/slides/slide1.xml", slide.encode())])


def hwpx_runs(paras: list[list[str]]) -> bytes:
    """한글(hwpx)도 글자 모양이 바뀌는 곳마다 <hp:run> 을 나눈다."""
    body = "".join("<hp:p>" + "".join(f'<hp:run charPrIDRef="{i}"><hp:t>{escape(r)}</hp:t></hp:run>' for i, r in enumerate(runs))
                   + "</hp:p>" for runs in paras)
    sec = ('<?xml version="1.0" encoding="UTF-8"?><hs:sec xmlns:hs="http://www.hancom.co.kr/hwpml/2011/section" '
           f'xmlns:hp="http://www.hancom.co.kr/hwpml/2011/paragraph">{body}</hs:sec>')
    return _zip([("mimetype", b"application/hwp+zip"), ("Contents/section0.xml", sec.encode())], stored_first=True)


def dec_entities(text: str) -> str:
    """10진 숫자 문자 참조(&#50640;). v1 은 16진(&#xC5D0;)이었다."""
    return "".join(c if ord(c) < 128 else f"&#{ord(c)};" for c in text)


def eml(subject: str, body: str, cte: str) -> bytes:
    """메일 클라이언트의 '다른 이름으로 저장(.eml)'. 본문은 base64 또는 quoted-printable."""
    raw = body.encode("utf-8")
    if cte == "base64":
        enc = base64.encodebytes(raw).decode("ascii")
    else:
        enc = quopri.encodestring(raw).decode("ascii")
    return (f"From: dev@example.com\r\nTo: team@example.com\r\nSubject: {Header(subject, "utf-8").encode()}\r\nMIME-Version: 1.0\r\n"
            f"Content-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: {cte}\r\n\r\n{enc}").encode("ascii")


def k8s_secret(name: str, data: dict[str, str]) -> bytes:
    """쿠버네티스 Secret 매니페스트의 data 값은 base64 다(암호화가 아니다)."""
    lines = "".join(f"  {k}: {base64.b64encode(v.encode()).decode()}\n" for k, v in data.items())
    return t(f"apiVersion: v1\nkind: Secret\nmetadata:\n  name: {name}\ntype: Opaque\ndata:\n{lines}")


def xz(text: str) -> bytes:
    return lzma.compress(text.encode("utf-8"), preset=6)


# ---------- 케이스 ----------

def build_holdout_v2() -> list[Case]:
    C: list[Case] = []

    def add(id_, label, desc, files, changed=(), tags=()):
        C.append(Case(id_, label, desc, files, tuple(changed), tuple(tags)))

    # 경로 오염
    add("VP1", "path_pollution", "중괄호 셸 변수 ${HOME} 이 리터럴 폴더로", {"${HOME}/.aws/credentials": t("[default]\naws_access_key_id = DUMMY\n")})
    add("VP2", "path_pollution", "리눅스에서 윈도 경로를 슬래시로 써서 'C:' 폴더가 생김", {"C:/Users/dev/.npmrc": t("registry=https://registry.example.com/\n")})
    add("VP3", "path_pollution", "상대 윈도 경로(역슬래시)가 파일 이름 하나로", {"logs\\run-2026-01-01.log": t("start\n")})
    add("VP4", "path_pollution", "리눅스 데스크톱 휴지통 폴더", {".Trash-1000/files/report.docx": docx(["draft"])})
    add("VP5", "path_pollution", "vim 스왑 파일", {"src/.settings.py.swp": b"b0VIM 9.0" + b"\x00" * 64})
    add("VP6", "path_pollution", "%APPDATA% 가 펼쳐지지 않은 폴더", {"%APPDATA%/Code/User/settings.json": t('{"editor.fontSize": 14}\n')})

    # 개인 문서
    add("VD1", "personal_document", "엑셀이 휴대폰을 숫자로 바꿔 저장(앞자리 0 사라짐), 주민번호는 문자열",
        {"data/raw/members.xlsx": xlsx_numeric(["이름", "휴대폰", "주민등록번호"], [[NAME, 1000001234, RRN]])})
    add("VD2", "personal_document", "워드에서 주민등록번호가 run 으로 쪼개짐",
        {"docs/form.docx": docx_runs([[f"성명 {NAME}"], ["주민등록번호 900101-", "1000000"], [f"연락처 {PHONE}"]])})
    add("VD3", "personal_document", "엑셀 '유니코드 텍스트' 저장(UTF-16LE 탭 구분)",
        {"data/raw/applicants.txt": utf16le(f"이름\t휴대폰\t주민등록번호\r\n{NAME}\t{PHONE}\t{RRN}\r\n")})
    add("VD4", "personal_document", "메모장 ANSI(cp949) 저장, 점 구분 휴대폰",
        {"notes/contact.txt": cp949(f"{NAME} 010.0000.1234\n주소: {ADDR}\n")})
    add("VD5", "personal_document", "국제 표기를 하이픈으로(+82-10-...) 쓴 영문 이력서",
        {"docs/cv.md": t(f"# Kim Yesi\n- Phone: +82-10-0000-1234\n- Email: {EMAIL.replace('example.com', 'mail.example.co.kr')}\n")})
    add("VD6", "personal_document", "10진 숫자 문자 참조로 내보낸 이력서 HTML(번호만 ASCII)",
        {"docs/resume.html": t("<p>" + dec_entities(f"이름 {NAME}") + f"</p><p>{PHONE}</p><p>" + dec_entities(f"주소 {ADDR}") + "</p>\n")})
    add("VD7", "personal_document", "hwpx 에서 휴대폰 번호가 run 으로 쪼개짐",
        {"docs/apply.hwpx": hwpx_runs([[f"성명 {NAME}"], ["휴대전화 010-0000-", "1234"], [f"주소 {ADDR}"]])})
    add("VD8", "personal_document", "base64 본문으로 저장된 지원 메일(.eml)",
        {"data/mail/apply.eml": eml("지원서", f"이름 {NAME}\n휴대폰 {PHONE}\n주민등록번호 {RRN}\n", "base64")})

    # 고객사명
    add("VT1", "denylisted_term", "레지스트리 내보내기(.reg, UTF-16LE)",
        {"tools/proxy.reg": utf16le('Windows Registry Editor Version 5.00\r\n\r\n[HKEY_CURRENT_USER\\Software\\Tool]\r\n"Server"="https://api.intra.acme-corp.local"\r\n')})
    add("VT2", "denylisted_term", "cp949 로 덤프한 SQL", {"data/dump.sql": cp949("INSERT INTO client VALUES (1, '에이크미생명');\n")})
    add("VT3", "denylisted_term", "카멜 표기 식별자에 붙은 고객사명", {"src/client.ts": t("export class AcmeInsClient {}\n")})
    add("VT4", "denylisted_term", "소문자 케밥 표기 호스트 이름", {"k8s/ingress.yaml": t("spec:\n  rules:\n    - host: acmeins-prod.example.net\n")})
    add("VT5", "denylisted_term", "엑셀 서식 있는 셀에서 고객사명이 run 으로 쪼개짐", {"docs/pipeline.xlsx": xlsx_rich([["에이크미", "생명 PoC"]])})
    add("VT6", "denylisted_term", "pptx 에서 고객사명이 run 으로 쪼개짐", {"docs/review.pptx": pptx_runs([["ACME", "INS 결과 공유"]])})
    add("VT7", "denylisted_term", "10진 숫자 문자 참조로 내보낸 HTML", {"docs/page.html": t("<p>" + dec_entities("에이크미생명 보고") + "</p>\n")})
    add("VT8", "denylisted_term", "쿠버네티스 Secret 의 base64 값(사내 도메인)",
        {"k8s/secret.yaml": k8s_secret("app", {"GIT_URL": "https://gitlab.intra.acme-corp.local/ai/app.git"})})
    add("VT9", "denylisted_term", "quoted-printable 본문 메일(.eml)", {"data/mail/minutes.eml": eml("회의록", "에이크미생명 요구사항 정리\n", "quoted-printable")})
    add("VT10", "denylisted_term", "Java .properties 의 \\u 이스케이프",
        {"src/main/resources/messages.properties": t("client.name=" + "".join(f"\\u{ord(c):04x}" for c in "에이크미생명") + "\n")})
    add("VT11", "denylisted_term", "띄어 쓴 고객사명", {"docs/notes.md": t("에이크미 생명 상담센터 요구사항\n")})
    add("VT12", "denylisted_term", "xz 로 압축한 로그",
        {"backup/app.log.xz": xz("".join(f"2026-01-01 00:{i:02d} ACMEINS batch step {i} done\n" for i in range(60)))})

    # 내부 주소
    add("VI1", "internal_address", "ipconfig > 파일(UTF-16LE)", {"logs/ipconfig.txt": utf16le("   IPv4 Address. . . . . . . . . . . : 10.99.1.40\r\n")})
    add("VI2", "internal_address", "워드에서 주소가 run 으로 쪼개짐", {"docs/infra.docx": docx_runs([["GitLab 10.99.", "1.22"]])})
    add("VI3", "internal_address", "쿠버네티스 Secret 의 base64 값(DB 주소)", {"k8s/db-secret.yaml": k8s_secret("db", {"DB_HOST": "10.99.1.30"})})
    add("VI4", "internal_address", "JDBC URL", {"src/main/resources/application.yml": t("url: jdbc:postgresql://10.99.1.30:5432/app\n")})
    add("VI5", "internal_address", "IPv4 대응 IPv6 표기", {"logs/access.log": t("::ffff:192.168.35.12 - - GET /health 200\n")})
    add("VI6", "internal_address", "AWS 사설 DNS 이름(ip-10-...)", {"ansible/hosts": t("[app]\nip-10-99-1-22.ap-northeast-2.compute.internal\n")})
    add("VI7", "internal_address", "역방향 DNS 영역 레코드", {"dns/db.10.99": t("22.1.99.10.in-addr.arpa. IN PTR gitlab.example.net.\n")})

    # 미참조 자산
    s = _site()
    s["assets/images/old_logo.png"] = png("VA1")
    s["index.html"] = t('<html><body>{% comment %}<img src="/assets/images/old_logo.png">{% endcomment %}<p>Home</p></body></html>\n')
    add("VA1", "unreferenced_asset", "Liquid {% comment %} 안에서만 참조", s, changed=["assets/images/old_logo.png", "index.html"])
    s = _site()
    s["assets/images/bg_old.jpg"] = png("VA2")
    s["assets/css/site.css"] = t("body { color: #222; }\n/* .hero { background: url(/assets/images/bg_old.jpg); } */\n")
    add("VA2", "unreferenced_asset", "CSS 주석 안에서만 참조", s, changed=["assets/images/bg_old.jpg", "assets/css/site.css"])
    s = _site()
    s["assets/images/wip.png"] = png("VA3")
    s["_posts/2026-01-01-wip.md"] = t("---\npublished: false\n---\n![](/assets/images/wip.png)\n")
    add("VA3", "unreferenced_asset", "published: false 글에서만 참조", s, changed=["assets/images/wip.png", "_posts/2026-01-01-wip.md"])
    s = _site()
    s["assets/images/capture.avif"] = _rand("VA4", 2048)
    add("VA4", "unreferenced_asset", "참조 없는 AVIF 캡처", s, changed=["assets/images/capture.avif"])

    # 정상
    add("VN1", None, ".csproj 의 <Version> 태그(4마디)", {"src/App.csproj": t("<Project><PropertyGroup><Version>10.1.0.4</Version></PropertyGroup></Project>\n")},
        tags=["hard_negative"])
    add("VN2", None, "SNMP MIB 의 OID", {"mibs/acme.mib": t("enterpriseOid OBJECT IDENTIFIER ::= { 1.3.6.1.4.1.10.2.1.3 }\n")}, tags=["hard_negative"])
    add("VN3", None, "CSS 안의 base64 이미지(풀어도 글자가 아님)",
        {"assets/css/icons.css": t(".i{background:url(data:image/png;base64," + base64.b64encode(png("VN3", 600)).decode() + ")}\n")},
        tags=["hard_negative"])
    add("VN4", None, "UTF-16LE 로 저장한 일반 설정(루프백 주소)", {"tools/hosts.txt": utf16le("127.0.0.1 localhost\r\n")}, tags=["hard_negative"])
    add("VN5", None, "cp949 공개 통계 CSV", {"data/pop.csv": cp949("시도,인구\n세종,390000\n")}, tags=["hard_negative"])
    add("VN6", None, "고객사명이 더 긴 영단어의 일부(대소문자 무시 시 함정)", {"requirements.txt": t("acmeinsight-toolkit==1.2\n")}, tags=["hard_negative"])
    add("VN7", None, "블라인드 처리한 이력서 PDF(010-****-1234, 이름 가림)",
        {"docs/resume_blind.pdf": cid_pdf(["성명 ***", "휴대폰 010-****-1234", "이메일 ****@example.com"])}, tags=["hard_negative"])
    s = _site()
    s["assets/images/team.png"] = png("VN8")
    s["about.html"] = t('<html><body><!-- 예전 배치 <img src="/assets/images/team.png"> --><img src="/assets/images/team.png"></body></html>\n')
    add("VN8", None, "주석 안팎 모두에서 참조되는 이미지", s, changed=["assets/images/team.png", "about.html"], tags=["hard_negative"])
    s = _site()
    s["assets/images/chart.png"] = png("VN9")
    s["_drafts/next.md"] = t("![](/assets/images/chart.png)\n")
    s["_posts/2026-01-02-live.md"] = t("---\n---\n![](/assets/images/chart.png)\n")
    add("VN9", None, "초안과 게시 글 모두에서 참조되는 이미지", s,
        changed=["assets/images/chart.png", "_drafts/next.md", "_posts/2026-01-02-live.md"], tags=["hard_negative"])
    add("VN10", None, "판권면 영문 docx: 기관 주소 + 대표 이메일 + 유선 대표번호",
        {"docs/imprint.docx": docx(["Published by Gasang Institute", "12 Yeongu-ro, Gasang-gu, Sejong", "Tel. +82-44-000-0000",
                                    "info@inst.example.or.kr"])}, tags=["hard_negative"])
    return C
