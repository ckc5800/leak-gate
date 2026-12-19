"""테스트 전용 완전 디코더. 케이스 라벨이 맞는지 검증하는 기준(오라클)이다.

압축(zip·gzip·FlateDecode PDF), JSON 이스케이프, 퍼센트 인코딩을 모두 풀어
텍스트 조각 목록으로 돌려준다. 탐지기에는 쓰지 않는다. 탐지기가 이 정도를
해야 하는지는 측정으로 정한다.
"""
from __future__ import annotations

import gzip
import io
import json
import re
import zipfile
import zlib
from urllib.parse import unquote


def views(data: bytes) -> list[str]:
    out: list[str] = []
    _walk(data, out, depth=0)
    return out


def _walk(data: bytes, out: list[str], depth: int) -> None:
    if depth > 3:
        return
    text = data.decode("utf-8", errors="ignore")
    out.append(text)
    out.append(unquote(text))
    for line in text.splitlines():
        line = line.strip()
        if line.startswith("{"):
            try:
                out.append(json.dumps(json.loads(line), ensure_ascii=False))
            except ValueError:
                pass
    if data[:4] == b"PK\x03\x04":
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            for name in z.namelist():
                _walk(z.read(name), out, depth + 1)
    if data[:2] == b"\x1f\x8b":
        _walk(gzip.decompress(data), out, depth + 1)
    if data[:5] == b"%PDF-":
        for m in re.finditer(rb"stream\n(.*?)\nendstream", data, re.S):
            try:
                _walk(zlib.decompress(m.group(1)), out, depth + 1)
            except zlib.error:
                pass


def contains(data: bytes, term: str) -> bool:
    return any(term in v for v in views(data))
