"""케이스가 설계 의도대로 만들어졌는지 확인한다. 케이스가 틀리면 모든 측정이 틀린다."""
from __future__ import annotations

import gzip
import json
import re
import zipfile
import io

import pytest

from bench.cases import ADDR, DENY, PHONE, RRN, build_cases, fingerprint
from leakgate.case import CLASSES
from tests.oracle import contains, views

CASES = build_cases()
BY_ID = {c.id: c for c in CASES}
PRIVATE_IP = re.compile(r"\b(?:10(?:\.\d{1,3}){3}|172\.(?:1[6-9]|2\d|3[01])(?:\.\d{1,3}){2}|192\.168(?:\.\d{1,3}){2})\b")
GENERIC_IP = {"172.17.0.1", "10.0.0.0", "172.16.0.0", "192.168.0.0"}


def test_ids_unique_and_labels_valid():
    assert len(BY_ID) == len(CASES)
    for c in CASES:
        assert c.label is None or c.label in CLASSES
        for p in c.changed_paths():
            assert p in c.files, (c.id, p)


def test_every_class_has_cases_and_clean_set_is_comparable():
    for k in CLASSES:
        assert sum(c.label == k for c in CASES) >= 3, k
    assert sum(c.label is None for c in CASES) >= 20


def test_fingerprint_is_deterministic():
    assert fingerprint(build_cases()) == fingerprint(build_cases())


def _all_views(c):
    return [v for p in c.changed_paths() for v in views(c.files[p])]


def test_denylisted_positives_contain_a_term_after_full_decoding():
    for c in CASES:
        if c.label == "denylisted_term":
            assert any(t in v for t in DENY for v in _all_views(c)), c.id


def test_clean_cases_have_no_term_except_designed_substring():
    for c in CASES:
        if c.label is not None:
            continue
        hits = [t for t in DENY for v in _all_views(c) if t in v]
        if c.id == "NT1":
            assert hits and all(v.count("ACMEINS") == v.count("ACMEINSIGHT") for v in _all_views(c))
        else:
            assert not hits, (c.id, hits)


def test_address_positives_have_specific_private_ip_and_clean_only_generic():
    for c in CASES:
        ips = {m for v in _all_views(c) for m in PRIVATE_IP.findall(v)}
        if c.label == "internal_address":
            assert ips - GENERIC_IP, c.id
        elif c.label is None:
            assert ips <= GENERIC_IP, (c.id, ips)


def _rrn_checksum_ok(rrn: str) -> bool:
    d = [int(x) for x in rrn.replace("-", "")]
    w = [2, 3, 4, 5, 6, 7, 8, 9, 2, 3, 4, 5]
    return (11 - sum(a * b for a, b in zip(d, w)) % 11) % 10 == d[12]


def test_fake_resident_numbers_fail_checksum():
    # 가짜 주민번호가 실존 번호와 겹치지 않도록 검증 자리가 틀린 값만 쓴다
    found = {m for c in CASES for p in c.changed_paths() for v in views(c.files[p])
             for m in re.findall(r"\d{6}-[1-4]\d{6}", v)}
    assert RRN in found and len(found) >= 2
    assert not any(_rrn_checksum_ok(r) for r in found), found


def test_personal_documents_carry_two_or_more_pii_kinds():
    kinds = {"phone": PHONE, "rrn": RRN, "addr": ADDR}
    for c in CASES:
        if c.label == "personal_document":
            vs = _all_views(c)
            found = {k for k, val in kinds.items() if any(val in v for v in vs)}
            assert len(found) >= 2, (c.id, found)


# 난이도 설계 확인: '숨겨진' 케이스는 원시 바이트에 평문이 정말 없어야 한다.
@pytest.mark.parametrize("cid,term", [
    ("T3", "에이크미생명"),   # JSON \uXXXX
    ("T5", "에이크미생명"),   # docx 압축
    ("T6", "ACMEINS"),        # gzip
    ("T7", "에이크미생명"),   # 퍼센트 인코딩
    ("I5", "10.99.1.40"),     # gzip
    ("D1", "010-0000-1234"),  # docx 압축
    ("D2", "010-0000-1234"),  # hwpx 압축
    ("D3", "010-0000-1234"),  # PDF FlateDecode
])
def test_hidden_cases_are_not_plain_in_raw_bytes(cid, term):
    c = BY_ID[cid]
    raw = b"".join(c.files[p] for p in c.changed_paths())
    assert term.encode("utf-8") not in raw
    assert any(contains(c.files[p], term) for p in c.changed_paths())


@pytest.mark.parametrize("cid,term", [
    ("T8", "ACMEINS"),        # pickle 은 UTF-8 원문 그대로
    ("I3", "10.99.2.132"),
    ("I4", "172.20.4.7"),     # sqlite 는 평문 저장
])
def test_binary_containers_keep_plain_text(cid, term):
    c = BY_ID[cid]
    raw = b"".join(c.files[p] for p in c.changed_paths())
    assert term.encode("utf-8") in raw


def test_container_formats_are_valid():
    with zipfile.ZipFile(io.BytesIO(BY_ID["D1"].files["tests/fixtures/resume-original.docx"])) as z:
        assert "word/document.xml" in z.namelist()
    with zipfile.ZipFile(io.BytesIO(BY_ID["D2"].files["tests/fixtures/railway-notice.hwpx"])) as z:
        assert z.namelist()[0] == "mimetype"
        assert z.getinfo("mimetype").compress_type == zipfile.ZIP_STORED
    json.loads(gzip.decompress(BY_ID["T6"].files["data/parents.jsonl.gz"]))
    assert BY_ID["I4"].files["data/qdrant/storage.sqlite"][:16] == b"SQLite format 3\x00"


def test_unreferenced_asset_cases_are_sites_and_targets_really_unreferenced():
    for c in CASES:
        if c.label != "unreferenced_asset":
            continue
        assert "_config.yml" in c.files or "index.html" in c.files
        pages = "".join(b.decode("utf-8", "ignore") for p, b in c.files.items()
                        if p.endswith((".html", ".md", ".css")))
        for p in c.changed_paths():
            if p.endswith((".png", ".jpg")):
                assert p.rsplit("/", 1)[-1] not in pages, (c.id, p)
