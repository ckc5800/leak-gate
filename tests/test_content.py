"""M2 내용 규칙: 디코더, 엄격 IP 패턴, 현행 점검과의 동치."""
from __future__ import annotations

import gzip
import json
import random
from urllib.parse import quote

import pytest

from bench.cases import DENY, _zip, build_cases, docx, gz, pdf
from leakgate.baselines import CURRENT_IP, current_practice
from leakgate.rules import decode as dec
from leakgate.rules.content import check_content, strict_ips


def joined(data: bytes) -> bytes:
    return b"\n".join(v for _, v in dec.views(data))


# ---------- 디코더 ----------

def test_zip_in_zip_and_where_path():
    inner = docx(["에이크미생명 내부 자료"])
    outer = _zip([("bundle/report.docx", inner)])
    ws = {w: v for w, v in dec.views(outer, "a.zip")}
    hit = [w for w, v in ws.items() if "에이크미생명".encode() in v]
    assert hit == ["a.zip!bundle/report.docx!word/document.xml"]


def test_gzip_pdf_json_pct():
    assert b"ACMEINS" in joined(gz("ACMEINS log"))
    assert b"ACMEINS" in joined(pdf(["ACMEINS report"]))
    assert "에이크미생명".encode() in joined(json.dumps({"t": "에이크미생명"}, ensure_ascii=True).encode())
    assert "에이크미생명".encode() in joined(quote("에이크미생명").encode())


def test_json_surrogate_pair():
    data = json.dumps({"t": "😀 ACMEINS"}, ensure_ascii=True).encode()
    assert b"\\ud83d\\ude00" in data
    assert "😀".encode() in joined(data)


def test_lone_surrogate_does_not_raise():
    assert b"?" in joined(b'{"t": "\\ud83d x"}')


@pytest.mark.parametrize("data", [
    b"PK\x03\x04" + b"\x00" * 100,             # 깨진 zip
    b"\x1f\x8b\x08\x00" + b"\xff" * 50,          # 깨진 gzip
    b"%PDF-1.4\nstream\n\x00\x01garbage\nendstream\n",  # 압축이 아닌 스트림
    b"%PDF-1.4\nstream\nno end",                 # endstream 없음
    b"%zz %", b"\\u12", b"",
])
def test_corrupt_input_does_not_raise(data):
    assert list(dec.views(data))


def test_gzip_bomb_is_capped(monkeypatch):
    monkeypatch.setattr(dec, "MAX_TOTAL", 1 << 20)
    ok = gzip.compress(b"\x00" * (512 << 10) + b"ACMEINS", mtime=0)
    assert b"ACMEINS" in joined(ok)  # 대조: 상한 안쪽은 푼다
    bomb = gzip.compress(b"\x00" * (8 << 20), mtime=0)
    vs = list(dec.views(bomb))
    assert sum(len(v) for _, v in vs[1:]) <= 1 << 20


def test_zip_bomb_is_capped(monkeypatch):
    monkeypatch.setattr(dec, "MAX_TOTAL", 1 << 20)
    z = _zip([(f"f{i}.txt", b"\x00" * (512 << 10)) for i in range(8)])
    vs = list(dec.views(z))
    inner = [v for w, v in vs if "!" in w]
    assert len(inner) == 2  # 상한(1MB)까지 두 개는 풀고 멈춘다
    assert sum(map(len, inner)) <= 1 << 20


def test_depth_limit():
    def wrap(n: int) -> bytes:
        data = b"ACMEINS"
        for _ in range(n):
            data = gzip.compress(data, mtime=0)
        return data
    assert b"ACMEINS" in joined(wrap(dec.MAX_DEPTH))
    assert b"ACMEINS" not in joined(wrap(dec.MAX_DEPTH + 1))  # 상한 밖은 못 본다(알려진 한계)


# ---------- 엄격 IP ----------

@pytest.mark.parametrize("text,ip", [
    ("git clone http://10.99.1.22:10000/x.git", "10.99.1.22"),
    ("triton_url: 192.168.35.12:8001", "192.168.35.12"),
    ("base_url=http://172.20.4.7:8000/v1", "172.20.4.7"),
    ("(10.1.2.3)", "10.1.2.3"),
    ("addr 10.99.1.22/24", "10.99.1.22"),      # 접두 길이가 붙은 장비 주소
    ("10.1.2.3.", "10.1.2.3"),                  # 문장 끝 마침표
    ("에이크미 10.99.1.40에 접속", "10.99.1.40"),  # 한글이 바로 붙음
])
def test_strict_ip_positive(text, ip):
    assert list(strict_ips(text.encode())) == [ip]


@pytest.mark.parametrize("text", [
    "Windows 10.0.19045.4529",          # 버전 번호(4마디, 마지막이 255 초과)
    "package 10.2.1.3.7",               # 버전 번호(5마디, 앞 4마디만 보면 주소 모양)
    "Windows-11-10.0.26100-SP0",        # 실제 저장소에서 가장 흔했던 현행 패턴 오탐
    "사설 대역 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16",
    "도커 브리지 172.17.0.1",
    "p50 10.4ms 처리량 10.2 rps",
    "doi 10.1007/s10462-020",
    "110.1.2.3", "1.10.1.2.3", "10.1.2.256", "192.168.1.255", "172.32.1.1", "8.8.8.8",
    "v10.4.2",
])
def test_strict_ip_negative(text):
    assert list(strict_ips(text.encode())) == []


def test_strict_hits_are_subset_of_current_pattern():
    """엄격 패턴이 잡는 것은 모두 현행 grep 패턴도 잡는다(엄격 패턴은 순수하게 좁히기만 한다)."""
    rng = random.Random(0)
    alphabet = b"0123456789...:/ a"
    hits = 0
    for _ in range(20000):
        data = bytes(rng.choice(alphabet) for _ in range(rng.randint(5, 30)))
        data = rng.choice([b"10.", b"172.2", b"192.168.", b""]) + data
        if list(strict_ips(data)):
            hits += 1
            assert CURRENT_IP.search(data), data
    assert hits > 100


def test_strict_equals_reference_regex():
    """후보 먼저 찾기 + 코드 경계 확인이 lookbehind 로 쓴 원래 정규식과 같은 판정인지 무작위 입력으로 확인."""
    import re
    ref = re.compile(rb"(?<![0-9.])(10|172|192)\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?![0-9]|\.[0-9])")

    def ref_ips(data: bytes) -> list[str]:
        out = []
        for m in ref.finditer(data):
            o = tuple(int(x) for x in m.group(1, 2, 3, 4))
            a, b = o[0], o[1]
            private = a == 10 or (a == 172 and 16 <= b <= 31) or (a == 192 and b == 168)
            ip = ".".join(map(str, o))
            if max(o) <= 255 and private and o[3] not in (0, 255) and ip != "172.17.0.1":
                out.append(ip)
        return out

    rng = random.Random(2)
    alphabet = b"0123456789...: a"
    hits = 0
    for _ in range(30000):
        data = bytes(rng.choice(alphabet) for _ in range(rng.randint(6, 28)))
        data = rng.choice([b"10.", b"172.2", b"192.168.", b"110.", b"1.10.", b""]) + data
        assert bool(ref_ips(data)) == bool(list(strict_ips(data))), data
        hits += bool(ref_ips(data))
    assert hits > 200


# ---------- 조립 ----------

def test_plain_broad_equals_current_practice():
    """decode=False, ip=broad 는 현행 점검과 같은 판정이어야 한다(M2 의 출발점)."""
    for c in build_cases():
        a = {(f.cls, f.path) for f in current_practice(c.files, c.changed_paths(), DENY)}
        b = {(f.cls, f.path) for f in check_content(c.files, c.changed_paths(), DENY, decode=False, ip="broad")}
        assert a == b, c.id


def test_one_finding_per_reason_per_file():
    data = gz(json.dumps({"t": "ACMEINS 10.99.1.1 ACMEINS"}, ensure_ascii=True))
    fs = check_content({"x.gz": data}, ["x.gz"], DENY)
    assert sorted(f.cls for f in fs) == ["denylisted_term", "internal_address"]
    assert fs[0].detail.startswith("x.gz!gz")
