"""개인 문서 규칙(rules/personal.py). 값은 모두 가짜다."""
from __future__ import annotations

import random
import re

import pytest

from bench.cases import docx
from leakgate.rules import personal as P
from leakgate.rules.personal import check_personal, has_address, has_phone, kinds_in, rrn_candidates


@pytest.mark.parametrize("text", [
    "휴대폰 010-0000-1234", "Mobile: 010.0000.1234", "010 0000 1234", "01000001234",
    "M. 011-000-1234", "(010-0000-1234)", "김예시010-0000-1234입니다",
    "x011-01157736302",   # 앞 후보(011-0115773)를 버린 뒤 겹친 위치의 번호. 무작위 대조가 찾은 결함
])
def test_phone_positive(text):
    assert has_phone(text)


@pytest.mark.parametrize("text", [
    "010-****-1234",                 # 가린 예시
    "02-000-0000", "044-000-0000",   # 유선(기관 대표번호)
    "1010-0000-1234", "010-0000-12345",
    "일반회계 3.010.0000.1234.9",     # 공개 보고서 표에서 실제로 걸렸던 모양
    "합계 010.0000.1234.123",
    r'PHONE = r"01[016789]-\d{3,4}-\d{4}"',
])
def test_phone_negative(text):
    assert not has_phone(text)


def test_rrn_shape_and_boundaries():
    assert list(rrn_candidates("주민등록번호 900101-1000000")) == ["9001011000000"]
    assert list(rrn_candidates("900101-1000000,920202-2000000")) == ["9001011000000", "9202022000000"]
    for bad in ["901301-1000000",       # 13월
                "900132-1000000",       # 32일
                "900101-9000000",       # 성별 자리 9
                "1900101-1000000",      # 앞에 숫자가 더 붙음
                "900101-10000000",      # 뒤에 숫자가 더 붙음
                "900101 1000000",       # 공백 구분은 보지 않는다(README M3 한계)
                "9001011000000"]:       # 구분자 없음(타임스탬프와 겹침)
        assert list(rrn_candidates(bad)) == [], bad


def test_rrn_checksum_switch():
    # 검증번호가 맞는 번호는 실행 중에만 만들고 저장소에는 남기지 않는다
    base = "900101100000"
    w = [2, 3, 4, 5, 6, 7, 8, 9, 2, 3, 4, 5]
    check = (11 - sum(int(d) * k for d, k in zip(base, w)) % 11) % 10
    valid = f"{base[:6]}-{base[6:]}{check}"
    invalid = f"{base[:6]}-{base[6:]}{(check + 1) % 10}"
    assert "rrn" in kinds_in(valid, rrn_checksum=True)
    assert "rrn" not in kinds_in(invalid, rrn_checksum=True)
    assert "rrn" in kinds_in(invalid, rrn_checksum=False)


@pytest.mark.parametrize("text,ok", [
    ("kim.yesi@example.com", False), ("a@sub.example.org", False), ("noreply@corp.co.kr", False),
    ("user@localhost", False), ("kim.yesi@corp-mail.co.kr", True), ("문의 yesi@gmail.com 로", True),
])
def test_email(text, ok):
    assert ("email" in kinds_in(text)) is ok


@pytest.mark.parametrize("text", [
    "서울특별시 가상구 예시로 12, 101동", "경북 포항시 북구 새천년대로 123",
    "전라남도 나주시 빛가람로 601", "12 Yesi-ro, Gasang-gu, Seoul",
    "323, \nJungbalsan-ro, Ilsandong-gu",   # 긴 도로명: 앞쪽 범위를 짧게 잡았을 때 놓쳤던 모양
])
def test_address_positive(text):
    assert has_address(text)


@pytest.mark.parametrize("text", [
    "서울로 3분 이동", "데이터를 정리하는 방법으로 2가지", "Seoul-ro is a street", "결과로 10.4ms",
])
def test_address_negative(text):
    assert not has_address(text)


def test_fast_matching_equals_reference_regexes():
    """후보 먼저 찾기 방식이 원래 정규식(앞뒤 경계 포함)과 같은 판정인지 무작위 입력으로 확인."""
    ref_phone = re.compile(r"(?<![0-9])(?<![0-9]\.)01[016789][-. ]?[0-9]{3,4}[-. ]?[0-9]{4}(?![0-9])(?!\.[0-9])")
    ref_rrn = re.compile(r"(?<![0-9])([0-9]{2})(0[1-9]|1[0-2])(0[1-9]|[12][0-9]|3[01])-([1-8])([0-9]{6})(?![0-9])")
    rng = random.Random(1)
    alphabet = "0123456789-. a"
    hits = [0, 0]
    for _ in range(30000):
        t = "".join(rng.choice(alphabet) for _ in range(rng.randint(8, 26)))
        t = rng.choice(["010", "9001", "", "1", "900101-", "3001231-4", "9001011-"]) + t
        a, b = bool(ref_phone.search(t)), has_phone(t)
        assert a == b, t
        c, d = bool(ref_rrn.search(t)), bool(list(rrn_candidates(t)))
        assert c == d, t
        hits[0] += a
        hits[1] += c
    assert hits[0] > 100 and hits[1] > 5


def test_strong_signal_requirement():
    org = {"colophon.md": "발행처 전라남도 나주시 빛가람로 601 문의 info@corp-mail.co.kr".encode()}
    assert check_personal(org, list(org), require_strong=True) == []
    assert [f.detail for f in check_personal(org, list(org), require_strong=False)] == ["email,address"]
    card = {"card.md": "팀장 M. 010-0000-1234 kim.yesi@corp-mail.co.kr".encode()}
    assert [f.detail for f in check_personal(card, list(card))] == ["phone,email"]


def test_single_kind_passes_and_detail_has_no_values():
    one = {"README.md": b"contact: kim.yesi@corp-mail.co.kr"}
    assert check_personal(one, list(one)) == []
    f = check_personal({"r.docx": docx(["010-0000-1234", "900101-1000000"])}, ["r.docx"])
    assert f[0].detail == "phone,rrn"
    assert "010" not in f[0].detail


def test_kinds_combine_across_views_of_same_file():
    """한 파일 안이면 서로 다른 보기(원본, 압축 해제)에서 나온 종류도 합친다."""
    data = docx(["휴대폰 010-0000-1234"], creator="kim.yesi@corp-mail.co.kr")
    assert [x.detail for x in check_personal({"a.docx": data}, ["a.docx"])] == ["phone,email"]


def test_strong_set():
    assert P.STRONG == {"phone", "rrn"}


def test_fast_email_equals_reference():
    rng = random.Random(3)
    alphabet = "ab.-_@ 1%"
    hits = 0
    for _ in range(30000):
        t = "".join(rng.choice(alphabet) for _ in range(rng.randint(5, 30)))
        t = rng.choice(["", "kim@", "x.y@corp", "@a.b"]) + t + rng.choice(["", ".com", ".kr x"])
        ref = any(not P._EMAIL_SKIP.search(m.group()) for m in P.EMAIL.finditer(t))
        assert ref == P.has_email(t), t
        hits += ref
    assert hits > 200
