"""M3.1(홀드아웃 v1 보완) 단위 테스트. 보완 계획 9개 항목마다 잡을 것과 잡지 말 것을 둘 다 둔다."""
from __future__ import annotations

import base64
import random
import re

from bench.cases import _site, png, t
from bench.holdout import cp949, docx_runs, pptx, utf16le, xlsx
from leakgate.gate import DETECTORS
from leakgate.rules.assets import check_assets
from leakgate.rules.content import strict_ips, term_hit_ci
from leakgate.rules.decode import alt_text, office_text, views
from leakgate.rules.paths import check_paths
from leakgate.rules.personal import has_phone


def texts(data: bytes, where: str = "f") -> list[str]:
    return [v.decode("utf-8", "ignore") for _, v in views(data, where, normalize=True)]


def any_in(needle: str, data: bytes, where: str = "f") -> bool:
    return any(needle in s for s in texts(data, where))


# 1. UTF-8 이 아닌 텍스트
def test_alt_text_encodings():
    assert alt_text(utf16le("ACMEINS 메모")) == ("utf16", "ACMEINS 메모".encode())
    assert alt_text("Reply from 10.99.1.40".encode("utf-16-le"))[0] == "utf16"  # BOM 없는 UTF-16LE
    assert alt_text("Reply 10.99.1.40".encode("utf-16-be"))[0] == "utf16"
    assert alt_text(cp949("에이크미생명,AI팀")) == ("cp949", "에이크미생명,AI팀".encode())
    assert alt_text("이미 UTF-8".encode()) is None
    assert alt_text(b"plain ascii") is None
    assert alt_text(png("x")) is None                      # 이진 파일
    assert alt_text(bytes(range(256)) * 4) is None          # NUL 이 섞인 임의 바이트
    assert alt_text(b"\x01\x00\x00\x00" * 100) is None      # 양쪽 바이트 모두 NUL 이 많으면 UTF-16 이 아니다(UTF-32·정수 배열)
    assert alt_text(b"IDX\x00" + cp949("에이크미생명 목록")) is None  # NUL 이 낀 이진 파일은 cp949 로 읽지 않는다
    assert not any(w.endswith(("|utf16", "|cp949")) for w, _ in views(png("x"), "a.png", normalize=True))


def test_normalize_is_off_by_default():
    assert not any_in("에이크미생명", b"") and "에이크미생명" not in "".join(
        v.decode("utf-8", "ignore") for _, v in views(cp949("에이크미생명"), "f"))


# 2. 오피스 XML 글자만 보기
def test_office_text_joins_runs_but_keeps_paragraphs_apart():
    d = docx_runs([["에이크미", "생명"], ["010-"], ["0000-1234"]])
    joined = [s for s in texts(d, "a.docx") if "에이크미생명" in s]
    assert joined
    assert all("010-0000-1234" not in s for s in texts(d, "a.docx"))  # 다른 문단끼리는 이어 붙이지 않는다
    assert any_in("ACMEINS 결과", pptx(["ACMEINS 결과"]), "a.pptx")
    from bench.holdout_v2 import pptx_runs
    two = texts(pptx_runs([["010-"], ["0000-1234"]]), "a.pptx")
    assert any("010-\n0000-1234" in s for s in two) and all("010-0000-1234" not in s for s in two)  # 슬라이드 문단도 나눈다
    x = office_text(b"<si><r><t>A&amp;B</t></r><r><t>C</t></r></si><si><t>D</t></si>")
    assert x == b"A&BC\nD\n"
    xt = [s for s in texts(xlsx([["gitlab", "10.99.1.22"]]), "a.xlsx") if "gitlab" in s and "<" not in s]
    assert xt and "gitlab\n10.99.1.22" in xt[0]  # 공유 문자열 항목은 줄로 나눈다


# 3. 문자 참조
def test_entities():
    assert any_in("에이크미생명", "&#xC5D0;&#xC774;&#xD06C;&#xBBF8;&#xC0DD;&#xBA85;".encode())
    assert any_in("에이크미생명", "".join(f"&#{ord(c)};" for c in "에이크미생명").encode())
    assert any_in("A&B", b"A&amp;B")


# 4. base64
def test_base64_text_decoded_and_garbage_ignored():
    enc = base64.b64encode("ACMEINS 계약 메모".encode()).decode()
    assert any_in("ACMEINS 계약", f'{{"note": "data:text/plain;base64,{enc}"}}'.encode())
    body = "에이크미생명 요구사항 정리: 상담 녹취 STT 정확도, 응답 지연, 보안 점검 일정 확인"
    long = base64.encodebytes(body.encode())  # 76자마다 줄바꿈(메일). 한 줄씩 풀면 글자가 줄 경계에서 끊긴다
    assert len(long.splitlines()) >= 2 and any_in(body, b"Content-Transfer-Encoding: base64\r\n\r\n" + long)
    ctrl = base64.b64encode(bytes(range(1, 31)) * 3)  # UTF-8 로는 읽히지만 제어 문자뿐
    assert not any(w.endswith("|b64") for w, _ in views(b"x " + ctrl + b" y", "f", normalize=True))
    img = base64.b64encode(png("g", 600))
    assert not any(w.endswith("|b64") for w, _ in views(b"url(data:image/png;base64," + img + b")", "a.css", normalize=True))
    assert not any(w.endswith("|b64") for w, _ in views(b"short dGVzdA== only", "f", normalize=True))  # 20자 미만
    two = base64.b64encode(b"hello there ACME").decode() + " " + base64.b64encode(b"INS world, again").decode()
    assert not term_hit_ci(b"".join(v for w, v in views(two.encode(), "f", normalize=True) if w.endswith("|b64")), b"ACMEINS")


# 5. 용어 일치
def test_term_ci_boundaries():
    assert term_hit_ci(b'os.environ["ACMEINS_API_KEY"]', b"ACMEINS")
    assert term_hit_ci(b"https://acmeins.co.kr/contact", b"ACMEINS")
    assert term_hit_ci(b"acmeins-prod", b"ACMEINS")
    assert not term_hit_ci(b"acmeinsight-toolkit", b"ACMEINS")
    assert not term_hit_ci(b"macmeins", b"ACMEINS")
    assert term_hit_ci("에이크미생명상담센터".encode(), "에이크미생명".encode())  # 한글 용어는 전과 같다
    assert term_hit_ci("ACMEINS상담".encode(), b"ACMEINS")                 # 한글이 붙어도


# 6. 휴대폰 표기
def test_phone_intl_and_spaced():
    for s in ["+82 10-0000-1234", "+82-10-0000-1234", "+8210 0000 1234", "+82 (0)10 0000 1234", "010 - 0000 - 1234",
              "010 -0000- 1234"]:
        assert has_phone(s, intl=True), s
        assert not has_phone(s) or s.startswith("+8210 "), s
    for s in ["+82 2-000-0000", "+82 31 000 0000", "1010 - 0000 - 1234", "010 - 0000 - 12345", "+82 10-0000-1234.5"]:
        assert not has_phone(s, intl=True), s


def test_phone_intl_equals_reference_regex():
    ref = re.compile(r"(?<![0-9])(?<![0-9]\.)(?:01[016789][-. ]?[0-9]{3,4}[-. ]?[0-9]{4}"
                     r"|(?:\+82[ -]?(?:\(0\)[ -]?)?|0)1[016789](?: ?[-.] ?| )?[0-9]{3,4}(?: ?[-.] ?| )?[0-9]{4})"
                     r"(?![0-9])(?!\.[0-9])")
    rng = random.Random(7)
    hits = 0
    for _ in range(40000):
        body = "".join(rng.choice("0123456789 -.") for _ in range(rng.randint(8, 22)))
        s = rng.choice(["", "010", "+82 10", "+82", "1", "+82 (0)", "010 - "]) + body
        assert bool(ref.search(s)) == has_phone(s, intl=True), s
        hits += has_phone(s, intl=True)
    assert hits > 1000


# 7. 이미지 참조
def _site_with(extra: dict[str, bytes]) -> dict[str, bytes]:
    s = _site()
    s["assets/images/x.png"] = png("x")
    s.update(extra)
    return s


def test_comment_and_draft_refs_do_not_count():
    hidden = [
        {"projects/a.html": t('<p>a</p><!-- <img src="/assets/images/x.png"> -->')},
        {"index.html": t('{% comment %}<img src="/assets/images/x.png">{% endcomment %}')},
        {"assets/css/site.css": t("/* .h { background: url(/assets/images/x.png) } */")},
        {"_drafts/p.md": t("![](/assets/images/x.png)")},
    ]
    for extra in hidden:
        files = _site_with(extra)
        assert check_assets(files, ["assets/images/x.png"], "resolve", strip_comments=True), extra
        assert not check_assets(files, ["assets/images/x.png"], "resolve"), extra  # 끄면 전처럼 참조로 센다
    live = _site_with({"about.html": t('<!-- old <img src="/assets/images/x.png"> --><img src="/assets/images/x.png">')})
    assert not check_assets(live, ["assets/images/x.png"], "resolve", strip_comments=True)
    nojekyll = _site_with({"_drafts/p.md": t("![](/assets/images/x.png)"), ".nojekyll": b""})
    assert not check_assets(nojekyll, ["assets/images/x.png"], "resolve", strip_comments=True)
    md_glob = _site_with({"README.md": t("src/* 와 ![](/assets/images/x.png) 와 lib/*/a")})
    assert not check_assets(md_glob, ["assets/images/x.png"], "resolve", strip_comments=True)  # md 에는 /* */ 를 안 지운다


# 8. 역슬래시 경로
def test_backslash_paths():
    assert check_paths(["C:\\Users\\dev\\token.json"], backslash=True)
    assert check_paths(["logs\\run.log"], backslash=True)
    assert check_paths(["build/out\\app.log"], backslash=True)  # 앞 폴더는 정상이고 마지막 이름에만 있어도
    assert not check_paths(["C:\\Users\\dev\\token.json"])
    assert not check_paths(["src/app.py", "docs/a b.md"], backslash=True)


# 9. 버전 문자열
def test_version_context():
    ips = lambda s: list(strict_ips(s.encode(), version_ctx=True))  # noqa: E731
    assert ips('[assembly: AssemblyVersion("10.1.2.3")]') == []
    assert ips("<Version>10.1.0.4</Version>") == []
    assert ips("tool --version 10.2.3.4") == [] and ips("v10.2.3.4") == [] and ips("VERSION=10.2.3.4") == []
    assert ips("server 10.99.1.22") == ["10.99.1.22"]          # 'server' 안의 'ver' 는 아니다
    assert ips("version\nhost 10.99.1.22") == ["10.99.1.22"]   # 윗줄은 보지 않는다
    assert ips("version " + "x" * 30 + " 10.99.1.22") == ["10.99.1.22"]  # 25자보다 멀면 버전 표시로 보지 않는다
    assert ips("Vendor 10.99.1.22") == ["10.99.1.22"] and ips("via 10.99.1.22") == ["10.99.1.22"]  # v 로 시작하는 단어
    assert ips("version: 1.0  # 이 줄과 상관없이 아주 긴 설명이 붙은 뒤 10.99.1.22") == ["10.99.1.22"]  # 25자 밖
    assert list(strict_ips(b'AssemblyVersion("10.1.2.3")')) == ["10.1.2.3"]  # 끄면 전과 같다


def test_m31_keeps_m0_results():
    from bench.cases import DENY, build_cases
    from bench.score import run, summarize
    s = summarize(run(build_cases(), DETECTORS["m31"], DENY))
    assert s["caught"] == s["positives"] and s["attributed"] == s["positives"] and s["clean"]["flagged"] == 0
