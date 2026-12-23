"""내용 검사용 디코더. 파일 바이트에서 검사할 '보기(view)'들을 만든다.

- 원본 바이트는 항상 첫 보기다.
- 컨테이너: zip(docx·hwpx·xlsx·pptx 포함), gzip, PDF FlateDecode 스트림을 풀어 다시 보기로 넣는다.
- 텍스트 정규화: JSON \\uXXXX 이스케이프, URL 퍼센트 인코딩을 푼 것을 보기로 더한다.
- PDF 본문: pdftext.extract_text 로 글리프 번호를 글자로 되돌린 보기를 더한다(M3).

압축 폭탄 대비로 깊이와 풀어낸 총량에 상한을 둔다. 상한을 넘으면 거기서 멈추고
그때까지 만든 보기만 검사한다(한계: 상한 밖은 못 본다, README M2).
"""
from __future__ import annotations

import io
import re
import zipfile
import zlib
from typing import Iterator
from urllib.parse import unquote_to_bytes

from .pdftext import extract_text

MAX_DEPTH = 3
MAX_TOTAL = 64 * 1024 * 1024  # 파일 하나에서 풀어낼 수 있는 총 바이트
MAX_MEMBERS = 2000

_U_ESC = re.compile(rb"\\u([0-9a-fA-F]{4})")
_PCT = re.compile(rb"%[0-9A-Fa-f]{2}")
_PDF_STREAM = re.compile(rb"stream\r?\n")


class _Budget:
    def __init__(self) -> None:
        self.left = MAX_TOTAL
        self.truncated = False

    def take(self, n: int) -> bool:
        if n > self.left:
            self.truncated = True
            return False
        self.left -= n
        return True


def _inflate(data: bytes, wbits: int, budget: _Budget) -> bytes | None:
    d = zlib.decompressobj(wbits)
    try:
        out = d.decompress(data, budget.left + 1)
    except zlib.error:
        return None
    if d.unconsumed_tail:  # 상한보다 크다
        budget.truncated = True
        return None
    return out if budget.take(len(out)) else None


def _unescape_u(data: bytes) -> bytes:
    """\\uXXXX 를 UTF-8 로. 서로게이트 쌍도 합친다."""
    def code(m: re.Match) -> int:
        return int(m.group(1), 16)

    out = bytearray()
    pos = 0
    ms = list(_U_ESC.finditer(data))
    i = 0
    while i < len(ms):
        m = ms[i]
        out += data[pos:m.start()]
        c = code(m)
        if 0xD800 <= c < 0xDC00 and i + 1 < len(ms) and ms[i + 1].start() == m.end():
            lo = code(ms[i + 1])
            if 0xDC00 <= lo < 0xE000:
                c = 0x10000 + ((c - 0xD800) << 10) + (lo - 0xDC00)
                i += 1
                m = ms[i]
        out += chr(c).encode("utf-8", errors="replace") if not 0xD800 <= c < 0xE000 else b"?"
        pos = m.end()
        i += 1
    out += data[pos:]
    return bytes(out)


def _zip_members(data: bytes, budget: _Budget) -> Iterator[tuple[str, bytes]]:
    try:
        z = zipfile.ZipFile(io.BytesIO(data))
    except (zipfile.BadZipFile, ValueError):
        return
    with z:
        for k, info in enumerate(z.infolist()):
            if k >= MAX_MEMBERS:
                budget.truncated = True
                return
            if info.is_dir() or info.flag_bits & 0x1:  # 암호화된 항목은 못 연다
                continue
            if not budget.take(info.file_size):
                return
            try:
                with z.open(info) as f:
                    yield info.filename, f.read(info.file_size + 1)[: info.file_size]
            except (zipfile.BadZipFile, NotImplementedError, zlib.error, EOFError, RuntimeError):
                continue


def _pdf_streams(data: bytes, budget: _Budget) -> Iterator[tuple[str, bytes]]:
    for k, m in enumerate(_PDF_STREAM.finditer(data)):
        end = data.find(b"endstream", m.end())
        if end == -1:
            return
        raw = data[m.end():end]
        out = _inflate(raw, zlib.MAX_WBITS, budget)
        if out is not None:
            yield f"stream{k}", out
        if budget.truncated:
            return


def views(data: bytes, where: str = "", pdf_text: bool = True) -> Iterator[tuple[str, bytes]]:
    """(위치, 바이트) 보기들. 위치는 'a.docx!word/document.xml' 처럼 컨테이너 경로를 이어 붙인다."""
    budget = _Budget()
    yield from _walk(data, where, 0, budget, pdf_text)


def _walk(data: bytes, where: str, depth: int, budget: _Budget, pdf_text: bool) -> Iterator[tuple[str, bytes]]:
    yield where, data
    if b"\\u" in data:
        u = _unescape_u(data)
        if u != data:
            yield where + "|json", u
    if _PCT.search(data):
        p = unquote_to_bytes(data)
        if p != data:
            yield where + "|pct", p
    if depth >= MAX_DEPTH:
        return
    if data[:4] == b"PK\x03\x04":
        for name, sub in _zip_members(data, budget):
            yield from _walk(sub, f"{where}!{name}", depth + 1, budget, pdf_text)
    elif data[:2] == b"\x1f\x8b":
        out = _inflate(data, 16 + zlib.MAX_WBITS, budget)
        if out is not None:
            yield from _walk(out, f"{where}!gz", depth + 1, budget, pdf_text)
    elif data[:5] == b"%PDF-":
        for name, sub in _pdf_streams(data, budget):
            yield from _walk(sub, f"{where}!{name}", depth + 1, budget, pdf_text)
        if pdf_text:
            # 한국어 PDF 는 스트림을 풀어도 글리프 번호뿐이다. ToUnicode 로 본문을 되살린 보기를 더한다(M3)
            text = extract_text(data, lambda raw: _inflate(raw, zlib.MAX_WBITS, budget))
            if text.strip():
                yield f"{where}!text", text.encode("utf-8")


def decode_all(files, changed, pdf_text: bool = True) -> dict[str, list[tuple[str, bytes]]]:
    """바뀐 파일마다 보기 목록. 게이트가 한 번 풀어 내용 규칙들이 나눠 쓴다."""
    return {p: list(views(files.get(p, b""), p, pdf_text=pdf_text)) for p in changed}
