"""M4.1: 한글 경계(left·both)와 원본 바이트 조건(ctx·cs). 가짜 용어만 쓴다."""
from __future__ import annotations

import pickle
import zlib

import pytest

from leakgate.gate import DETECTORS
from leakgate.rules.content import _in_text, term_hit_m41

KO = "에이크미생명".encode()
EN = b"ACMEINS"


def hit(data: bytes, term: bytes, hangul: str = "left", raw: str = "ctx") -> bool:
    return term_hit_m41(data, term, None, hangul, raw)


def test_hangul_left_drops_longer_word():
    assert not hit("새에이크미생명보험".encode(), KO)              # 앞이 한글 음절: 더 긴 단어의 일부
    assert hit("에이크미생명 상담".encode(), KO)
    assert hit("(주)에이크미생명".encode(), KO)                   # 앞이 괄호
    assert hit("고객: 에이크미생명".encode(), KO)


def test_hangul_left_keeps_particle_both_drops_it():
    s = "에이크미생명의 요구사항".encode()
    assert hit(s, KO, "left")
    assert not hit(s, KO, "both")                                 # 조사가 붙으면 both 는 놓친다
    assert hit("에이크미생명 요구사항".encode(), KO, "both")


def test_hangul_keeps_ascii_word_boundary():
    assert not hit("x에이크미생명".encode(), KO) and not hit("에이크미생명_x".encode(), KO)  # git grep -w 와 같다
    assert hit("ACMEINS에이크미생명".encode(), b"ACMEINS")         # ASCII 용어 뒤 한글은 경계(M0 T2)


def test_hangul_later_occurrence_still_found():
    assert hit("새에이크미생명, 그리고 에이크미생명".encode(), KO)


def test_ctx_drops_match_inside_random_binary():
    blob = bytes([0x00, 0x13, 0xC7, 0x02, 0x91, 0xFE, 0x07, 0x88]) + b"acm" + bytes([0x9C, 0x01, 0xFF, 0x00, 0xD3, 0x10, 0x05, 0xA1])
    assert not hit(blob, b"ACM", raw="ctx")
    assert hit(blob, b"ACM", raw="cs")                            # 서명이 없으면 cs 는 대소문자 무시 그대로(남는다)
    assert not hit(b"\x89PNG" + blob, b"ACM", raw="cs")          # 서명이 있으면 대소문자를 가려 버린다


def test_ctx_keeps_length_prefixed_string():
    data = pickle.dumps(["ACMEINS 상담센터 STT 배포"], protocol=5)  # 앞은 pickle 길이 바이트, 뒤는 텍스트
    assert hit(data, EN, raw="ctx")


def test_ctx_edges_and_partial_utf8():
    assert hit(EN, EN, raw="ctx")                                 # 파일 전체가 용어(빈 창은 텍스트)
    s = "가나다ACMEINS".encode()                                  # 앞 8바이트 창은 '가'의 중간에서 시작한다
    assert _in_text(s, 9, 16)                                     # 잘린 글자를 다듬고 '나다' 를 텍스트로 본다
    assert not _in_text(b"\x00\x01\x02\x03\x04\x05\x06\x07ACMEINS\x80\x81\x82\x83\x84\x85\x86\x87", 8, 15)
    assert hit(("가" * 5 + "ACMEINS").encode() + b"\x00\x01\x02\x03\x04\x05\x06\x07", EN, raw="ctx")  # 앞만 텍스트


def test_cs_case_sensitive_only_in_binary_signature():
    png = b"\x89PNG\r\n\x1a\n" + b"\x00\x01acmeins\x02\x03"
    assert not hit(png, EN, raw="cs")
    assert hit(b"\x89PNG\r\n\x1a\n\x00\x01ACMEINS\x02", EN, raw="cs")
    assert hit(b"note: acmeins", EN, raw="cs")                    # 텍스트 보기는 대소문자 무시 그대로


def test_ctx_vs_cs_on_inflated_image_stream():
    # PDF 안 이미지 스트림을 풀면 서명 없는 이진이다. cs 는 대소문자 무시로 남고 ctx 는 버린다
    pix = bytes([0xFF, 0x00, 0x80, 0x7F, 0x01, 0xFE, 0x10, 0xEF]) + b"aCm" + bytes([0x00, 0xFF, 0x81, 0x02, 0x9A, 0x00, 0x11, 0xC0])
    assert hit(pix, b"ACM", raw="cs")
    assert not hit(pix, b"ACM", raw="ctx")
    assert zlib.decompress(zlib.compress(pix)) == pix


@pytest.mark.parametrize("name", ["m41_left_ctx", "m41_left_cs", "m41_both_ctx", "m41_both_cs"])
def test_m41_subset_of_m31_and_keeps_case_results(name):
    from bench.cases import DENY, build_cases
    from bench.score import run, summarize
    cases = build_cases()
    for c in cases:
        base = {(f.cls, f.path) for f in DETECTORS["m31"](c.files, c.changed, DENY)}
        new = {(f.cls, f.path) for f in DETECTORS[name](c.files, c.changed, DENY)}
        assert new <= base, c.id
    s = summarize(run(cases, DETECTORS[name], DENY))
    assert s["caught"] == s["positives"] and s["clean"]["flagged"] == 0
