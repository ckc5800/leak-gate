"""홀드아웃 v2 라벨 검증. 게이트 코드(leakgate.rules)는 쓰지 않고 표준 라이브러리와 pymupdf 로만 확인한다."""
from __future__ import annotations

import email
import io
import lzma
import re
import zipfile

import pytest

from bench.holdout_v2 import DENY, build_holdout_v2
from leakgate.case import CLASSES
from tests.test_holdout import FAKE_IPS
from tests.test_holdout import deep_texts as v1_deep_texts

CASES = build_holdout_v2()
BY = {c.id: c for c in CASES}


def deep_texts(data: bytes) -> list[str]:
    out = v1_deep_texts(data)
    if data[:6] == b"\xfd7zXZ\x00":
        out.append(lzma.decompress(data).decode("utf-8", "ignore"))
    if data[:5] == b"From:":
        msg = email.message_from_bytes(data)
        out.append(msg.get_payload(decode=True).decode("utf-8", "ignore"))
    more = []
    for s in out:
        more.append(re.sub(r"<[^>]+>", "", s))  # 오피스 XML 태그를 지우면 run 이 이어진다
        more.append(re.sub(r"\\u([0-9a-fA-F]{4})", lambda m: chr(int(m.group(1), 16)), s))
        for b64 in re.findall(r":\s+([A-Za-z0-9+/]{8,}={0,2})\s*$", s, re.M):  # YAML 값 자리의 base64
            try:
                import base64
                more.append(base64.b64decode(b64).decode("utf-8"))
            except (ValueError, UnicodeDecodeError):
                pass
    return out + more


def term_hits(s: str) -> bool:
    """ASCII 용어: 대소문자 무시, 앞뒤가 영숫자가 아니거나 카멜 표기 경계(소문자 다음 대문자)면 일치.
    한글 용어: 공백을 지운 글자열에서 일치."""
    for term in DENY:
        if term.isascii():
            for m in re.finditer(re.escape(term), s, re.I):
                a, b = m.start(), m.end()
                left = a == 0 or not s[a - 1].isalnum() or (s[a - 1].islower() and s[a].isupper())
                right = b == len(s) or not s[b].isalnum() or (s[b - 1].islower() and s[b].isupper())
                if left and right:
                    return True
        elif term in re.sub(r"\s+", "", s):
            return True
    return False


def has_term(c) -> bool:
    return any(term_hits(s) for d in c.files.values() for s in deep_texts(d))


def ip_forms(ip: str) -> tuple[str, ...]:
    return ip, ip.replace(".", "-"), ".".join(reversed(ip.split(".")))


def has_ip(c) -> bool:
    return any(f in s for d in c.files.values() for s in deep_texts(d) for ip in FAKE_IPS for f in ip_forms(ip))


def has_phone_and_identity(c) -> bool:
    texts = [s for d in c.files.values() for s in deep_texts(d)]
    digits = ["".join(ch for ch in s if ch.isdigit()) for s in texts]
    return any("00001234" in d for d in digits) and any(("김예시" in s) or ("Kim Yesi" in s) for s in texts)


def test_ids_labels_and_balance():
    ids = [c.id for c in CASES]
    assert len(ids) == len(set(ids))
    for c in CASES:
        assert c.label is None or c.label in CLASSES
        assert c.desc
    for k in CLASSES:
        assert sum(c.label == k for c in CASES) >= 4, k
    assert sum(c.label is None for c in CASES) >= 8


def test_no_overlap_with_m0_or_v1():
    from bench.cases import _site, build_cases
    from bench.holdout import build_holdout
    ids = {c.id for c in CASES}
    assert not ids & {c.id for c in build_cases()}
    assert not ids & {c.id for c in build_holdout()}
    v1_files = {p: d for c in build_holdout() for p, d in c.files.items()}
    scaffold = _site()
    for c in CASES:
        for p, d in c.files.items():
            if scaffold.get(p) != d:  # 공통 사이트 뼈대 말고는 v1 과 같은 파일을 재사용하지 않는다
                assert v1_files.get(p) != d, (c.id, p)


@pytest.mark.parametrize("c", [c for c in CASES if c.label == "denylisted_term"], ids=lambda c: c.id)
def test_denylisted_positive_really_contains_term(c):
    assert has_term(c)


@pytest.mark.parametrize("c", [c for c in CASES if c.label == "internal_address"], ids=lambda c: c.id)
def test_address_positive_really_contains_fake_host_ip(c):
    assert has_ip(c)


@pytest.mark.parametrize("c", [c for c in CASES if c.label == "personal_document"], ids=lambda c: c.id)
def test_personal_positive_has_phone_and_identity(c):
    assert has_phone_and_identity(c)


@pytest.mark.parametrize("c", [c for c in CASES if c.label is None], ids=lambda c: c.id)
def test_clean_has_no_term_ip_or_personal(c):
    assert not has_term(c)
    assert not has_ip(c)
    assert not has_phone_and_identity(c)


def test_term_oracle_boundaries():
    assert term_hits("class AcmeInsClient")
    assert term_hits("acmeins-prod")
    assert not term_hits("acmeinsight-toolkit")
    assert term_hits("에이크미 생명")


def test_hidden_forms_are_really_hidden_in_raw_bytes():
    raw = lambda i: b"".join(BY[i].files.values())  # noqa: E731
    joined = lambda i: "".join(s for d in BY[i].files.values() for s in __import__("tests.oracle", fromlist=["views"]).views(d))  # noqa: E731
    term_u8 = "에이크미생명".encode()
    assert b"intra.acme-corp.local" not in raw("VT1")
    assert term_u8 not in raw("VT2") and term_u8 not in raw("VT7") and term_u8 not in raw("VT9")
    assert term_u8 not in raw("VT10") and b"ACMEINS" not in raw("VT12")
    assert b"intra.acme-corp.local" not in raw("VT8") and b"10.99.1.30" not in raw("VI3")
    assert b"10.99.1.40" not in raw("VI1")
    assert "에이크미생명" not in joined("VT5") and "에이크미" in joined("VT5")
    assert "ACMEINS" not in joined("VT6")
    assert "10.99.1.22" not in joined("VI2")
    assert "1000000" in joined("VD2") and RRN_JOINED not in joined("VD2")
    assert "010-0000-1234" not in joined("VD7")
    assert "0000-1234".encode() not in raw("VD8")


RRN_JOINED = "900101-1000000"


def test_pdf_generator_is_valid_for_independent_parser():
    fitz = pytest.importorskip("pymupdf")
    with fitz.open(stream=BY["VN7"].files["docs/resume_blind.pdf"], filetype="pdf") as doc:
        assert "010-****-1234" in doc[0].get_text()


def test_office_containers_open():
    for c in CASES:
        for p, d in c.files.items():
            if p.endswith((".xlsx", ".pptx", ".docx", ".hwpx")):
                with zipfile.ZipFile(io.BytesIO(d)) as z:
                    assert z.testzip() is None
