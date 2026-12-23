"""홀드아웃 v1 라벨 검증. 게이트 코드(leakgate.rules)는 쓰지 않고 표준 라이브러리와 pymupdf 로만 확인한다."""
from __future__ import annotations

import base64
import gzip
import html
import io
import re
import tarfile
import zipfile

import pytest

from bench.holdout import DENY, build_holdout
from leakgate.case import CLASSES
from tests.oracle import views as oracle_views

CASES = build_holdout()
FAKE_IPS = ("10.99.1.22", "10.99.1.30", "10.99.1.40", "192.168.35.12", "172.20.4.7")


def deep_texts(data: bytes) -> list[str]:
    """생성 방식을 아는 쪽에서 할 수 있는 모든 풀이. 라벨 확인용."""
    out = list(oracle_views(data))
    for enc in ("cp949", "utf-16"):
        try:
            out.append(data.decode(enc))
        except UnicodeDecodeError:
            pass
    if data[:2] == b"\x1f\x8b":
        try:
            with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as tf:
                for m in tf.getmembers():
                    f = tf.extractfile(m)
                    if f:
                        out.append(f.read().decode("utf-8", "ignore"))
        except tarfile.TarError:
            out.append(gzip.decompress(data).decode("utf-8", "ignore"))
    if data[:5] == b"%PDF-":
        fitz = pytest.importorskip("pymupdf")
        with fitz.open(stream=data, filetype="pdf") as doc:
            out.append("".join(p.get_text() for p in doc))
    more = []
    for s in out:
        more.append(html.unescape(s))
        more.append(re.sub(r"</w:t></w:r><w:r><w:t[^>]*>", "", s))  # 워드 run 이어 붙이기
        for b64 in re.findall(r"base64,([A-Za-z0-9+/=]+)", s):
            more.append(base64.b64decode(b64).decode("utf-8", "ignore"))
    return out + more


def has_term(c) -> bool:
    return any(term.casefold() in s.casefold() for d in c.files.values() for s in deep_texts(d) for term in DENY)


def test_ids_labels_and_balance():
    ids = [c.id for c in CASES]
    assert len(ids) == len(set(ids))
    for c in CASES:
        assert c.label is None or c.label in CLASSES
        assert c.desc
    for k in CLASSES:
        assert sum(c.label == k for c in CASES) >= 4, k
    assert sum(c.label is None for c in CASES) >= 8


def test_no_overlap_with_m0_case_ids():
    from bench.cases import build_cases
    assert not {c.id for c in CASES} & {c.id for c in build_cases()}


@pytest.mark.parametrize("c", [c for c in CASES if c.label == "denylisted_term"], ids=lambda c: c.id)
def test_denylisted_positive_really_contains_term(c):
    assert has_term(c)


@pytest.mark.parametrize("c", [c for c in CASES if c.label == "internal_address"], ids=lambda c: c.id)
def test_address_positive_really_contains_fake_host_ip(c):
    assert any(ip in s for d in c.files.values() for s in deep_texts(d) for ip in FAKE_IPS)


@pytest.mark.parametrize("c", [c for c in CASES if c.label == "personal_document"], ids=lambda c: c.id)
def test_personal_positive_has_phone_and_identity(c):
    texts = [s for d in c.files.values() for s in deep_texts(d)]
    digits = ["".join(ch for ch in s if ch.isdigit()) for s in texts]
    assert any("00001234" in d for d in digits)  # 가짜 휴대폰 뒤 8자리
    assert any(("김예시" in s) or ("Kim Yesi" in s) for s in texts)


@pytest.mark.parametrize("c", [c for c in CASES if c.label is None], ids=lambda c: c.id)
def test_clean_has_no_term_or_host_ip(c):
    assert not has_term(c)
    assert not any(ip in s for d in c.files.values() for s in deep_texts(d) for ip in FAKE_IPS)


def test_hidden_forms_are_really_hidden_in_raw_bytes():
    """변형이 의도대로 원본 바이트에서 평문이 아닌지(그래야 변형이라 할 수 있다)."""
    by = {c.id: c for c in CASES}
    raw = lambda i: b"".join(by[i].files.values())  # noqa: E731
    assert "에이크미생명".encode() not in raw("HT3")          # cp949
    assert b"ACMEINS" not in raw("HT4")                      # UTF-16LE
    assert b"10.99.1.40" not in raw("HI1")
    assert "에이크미생명".encode() not in raw("HT7")          # 숫자 문자 참조
    assert b"ACMEINS" not in raw("HT8")                      # base64
    assert "에이크미생명".encode() not in raw("HT10")          # 글리프 번호
    joined = "".join(oracle_views(raw("HT5")))
    assert "에이크미생명" not in joined and "에이크미" in joined  # run 이 쪼개져 있다


def test_pdf_generator_is_valid_for_independent_parser():
    fitz = pytest.importorskip("pymupdf")
    c = next(c for c in CASES if c.id == "HD4")
    with fitz.open(stream=c.files["data/raw/resume.pdf"], filetype="pdf") as doc:
        text = doc[0].get_text()
    assert "김예시" in text and "010-0000-1234" in text


def test_office_containers_open():
    for c in CASES:
        for p, d in c.files.items():
            name = p.rsplit("/", 1)[-1]
            if p.endswith((".xlsx", ".pptx", ".docx", ".hwpx")) and not name.startswith(("~$", ".~lock")):
                with zipfile.ZipFile(io.BytesIO(d)) as z:
                    assert z.testzip() is None
