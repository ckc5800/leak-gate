"""내용 검사용 디코더. 파일 바이트에서 검사할 '보기(view)'들을 만든다.

- 원본 바이트는 항상 첫 보기다.
- 컨테이너: zip(docx·hwpx·xlsx·pptx 포함), gzip, PDF FlateDecode 스트림을 풀어 다시 보기로 넣는다.
- 텍스트 정규화: JSON \\uXXXX 이스케이프, URL 퍼센트 인코딩을 푼 것을 보기로 더한다.
- PDF 본문: pdftext.extract_text 로 글리프 번호를 글자로 되돌린 보기를 더한다(M3).
- normalize(M3.1, 홀드아웃 v1 보완): UTF-8 이 아닌 텍스트(UTF-16·cp949), 오피스 XML 의 글자만 보기,
  HTML·XML 문자 참조, base64 조각을 푼 보기를 더한다.
- m71(M7.1, 카나리아·추가 점검 보완): pickle(프로토콜 2 이상)의 문자열 인자를 pickletools 로 뽑은 보기(실행하지 않음),
  SQLite 파일을 메모리에서 열어 텍스트 셀과 그 안의 pickle 문자열을 모은 보기를 더하고,
  이진 컨테이너(서명으로 판별)의 원본 바이트에는 정규화 보기(\\u·퍼센트·문자 참조·base64)를 만들지 않는다.

압축 폭탄 대비로 깊이와 풀어낸 총량에 상한을 둔다. 상한을 넘으면 거기서 멈추고
그때까지 만든 보기만 검사한다(한계: 상한 밖은 못 본다, README M2).
"""
from __future__ import annotations

import base64
import html
import io
import pickletools
import re
import sqlite3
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

# --- normalize 보기 ---
_BINARY_MAGIC = (b"PK\x03\x04", b"\x1f\x8b", b"%PDF-", b"\x89PNG", b"\xff\xd8\xff", b"GIF8", b"SQLite format 3",
                 b"\x80\x04", b"\x80\x05", b"\xfd7zXZ", b"BZh", b"RIFF", b"\x00\x00\x00")
MAX_ALT_DECODE = 8 * 1024 * 1024  # 이보다 큰 비 UTF-8 파일은 다른 인코딩으로 읽어 보지 않는다
# 문단·셀이 끝나는 태그는 줄바꿈·탭으로, 나머지 태그는 지운다. run 사이에는 아무것도 넣지 않아 쪼개진 글자가 이어진다
_XML_PARA_END = re.compile(rb"</(?:w:p|a:p|hp:p|si|row|p)>")
_XML_CELL_END = re.compile(rb"</c>")
_XML_BREAK = re.compile(rb"<(?:w:tab|w:br|a:br|hp:lineBreak|hp:tab)\b[^>]*/>")
_XML_TAG = re.compile(rb"<[^>]*>")
_ENT = re.compile(rb"&(?:#[0-9]{2,7}|#[xX][0-9A-Fa-f]{2,6}|[A-Za-z]{2,8});")
# base64 조각: 한 줄 20자 이상, 메일처럼 76자마다 줄을 바꾼 연속 줄도 한 조각으로 본다
_B64 = re.compile(rb"[A-Za-z0-9+/]{20,}={0,2}(?:\r?\n[A-Za-z0-9+/]{4,}={0,2})*")
_B64_MIN_TEXT = 6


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


def views(data: bytes, where: str = "", pdf_text: bool = True, normalize: bool = False,
          m71: bool = False, skip_bn: bool | None = None) -> Iterator[tuple[str, bytes]]:
    """(위치, 바이트) 보기들. 위치는 'a.docx!word/document.xml' 처럼 컨테이너 경로를 이어 붙인다."""
    budget = _Budget()
    yield from _walk(data, where, 0, budget, pdf_text, normalize, m71, skip_bn)


def alt_text(data: bytes) -> tuple[str, bytes] | None:
    """UTF-8 로 읽히지 않는 텍스트 파일을 UTF-16(BOM 이나 NUL 배치) 또는 cp949 로 읽어 UTF-8 로 돌려준다."""
    if not data or len(data) > MAX_ALT_DECODE or data.startswith(_BINARY_MAGIC):
        return None
    if data[:2] in (b"\xff\xfe", b"\xfe\xff"):
        try:
            return "utf16", data.decode("utf-16").encode("utf-8")
        except UnicodeDecodeError:
            return None
    n = min(len(data), 4096) // 2 * 2
    head = data[:n]
    if n >= 8:
        odd_nul, even_nul = head[1::2].count(0), head[0::2].count(0)
        for enc, a, b in (("utf-16-le", odd_nul, even_nul), ("utf-16-be", even_nul, odd_nul)):
            if a >= 0.3 * (n // 2) and b <= 0.05 * (n // 2):  # 한쪽 바이트만 NUL 이 많다 = ASCII 위주의 UTF-16
                try:
                    return "utf16", data[: len(data) // 2 * 2].decode(enc).encode("utf-8")
                except UnicodeDecodeError:
                    return None
    if 0 in head:
        return None  # NUL 이 섞인 이진 파일
    try:
        data.decode("utf-8")
        return None  # 이미 UTF-8(ASCII 포함). NUL 이 끼인 ASCII UTF-16 도 UTF-8 로는 유효해서 NUL 판정을 먼저 한다
    except UnicodeDecodeError:
        pass
    try:
        return "cp949", data.decode("cp949").encode("utf-8")
    except UnicodeDecodeError:
        return None


def office_text(data: bytes) -> bytes:
    t = _XML_PARA_END.sub(b"\n", data)
    t = _XML_CELL_END.sub(b"\t", t)
    t = _XML_BREAK.sub(b" ", t)
    t = _XML_TAG.sub(b"", t)
    return html.unescape(t.decode("utf-8", errors="ignore")).encode("utf-8")


def _b64_text(data: bytes, budget: _Budget) -> bytes | None:
    out = []
    for m in _B64.finditer(data):
        chunk = re.sub(rb"\s+", b"", m.group())
        chunk = chunk[: len(chunk) // 4 * 4] if not chunk.endswith(b"=") else chunk
        if not budget.take(len(chunk) * 3 // 4):  # 후보는 정규식에서 이미 20자 이상이다
            continue
        try:
            raw = base64.b64decode(chunk, validate=True)
            txt = raw.decode("utf-8")
        except (ValueError, UnicodeDecodeError):
            continue
        printable = sum(ch.isprintable() or ch in "\r\n\t" for ch in txt)
        if len(txt) >= _B64_MIN_TEXT and printable >= 0.9 * len(txt):
            out.append(raw)
    return b"\n".join(out) if out else None


def _text_views(data: bytes, where: str, budget: _Budget, normalize: bool, b64: bool = True) -> Iterator[tuple[str, bytes]]:
    if b"\\u" in data:
        u = _unescape_u(data)
        if u != data:
            yield where + "|json", u
    if _PCT.search(data):
        p = unquote_to_bytes(data)
        if p != data:
            yield where + "|pct", p
    if not normalize:
        return
    if where.lower().endswith(".xml") and b"<" in data:
        yield where + "|text", office_text(data)
    elif _ENT.search(data):
        e = html.unescape(data.decode("utf-8", errors="ignore")).encode("utf-8")
        if e != data:
            yield where + "|ent", e
    if b64 and 0 not in data[:4096]:  # 이진 파일의 우연한 영숫자 줄은 풀지 않는다
        d = _b64_text(data, budget)
        if d is not None:
            yield where + "|b64", d
            yield from _text_views(d, where + "|b64", budget, normalize, b64=False)


MAX_SQLITE = 64 * 1024 * 1024
MAX_CELLS = 500_000


def pickle_strings(data: bytes, budget: _Budget | None = None) -> bytes | None:
    """pickle 의 문자열·바이트 인자를 줄 단위로 모은다. pickletools.genops 는 명령을 읽기만 하고 실행하지 않는다."""
    out: list[bytes] = []
    try:
        for _op, arg, _pos in pickletools.genops(io.BytesIO(data)):
            if isinstance(arg, str):
                b = arg.encode("utf-8", "surrogatepass")
            elif isinstance(arg, (bytes, bytearray)) and len(arg) >= 4:
                b = bytes(arg)
                if b[:1] == b"\x80":
                    b = pickle_strings(b, budget) or b""
            else:
                continue
            if budget is not None and not budget.take(len(b)):
                break
            out.append(b)
    except Exception:  # 잘리거나 다른 형식이면 거기까지 모은 것만 쓴다
        pass
    return b"\n".join(out) if out else None


def _is_pickle(data: bytes) -> bool:
    return data[:1] == b"\x80" and data[1:2] in (b"\x02", b"\x03", b"\x04", b"\x05")


def sqlite_text(data: bytes, budget: _Budget) -> bytes | None:
    """SQLite 파일을 메모리에서 열어 텍스트 셀과 BLOB 안의 pickle 문자열·UTF-8 텍스트를 모은다."""
    if len(data) > MAX_SQLITE:
        return None
    out: list[bytes] = []
    try:
        con = sqlite3.connect(":memory:")
        con.deserialize(data)
        con.execute("PRAGMA query_only = 1")
        tables = [r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'")]
        cells = 0
        for t in tables:
            for row in con.execute(f'SELECT * FROM "{t.replace(chr(34), chr(34) * 2)}"'):
                for v in row:
                    cells += 1
                    if isinstance(v, str):
                        b = v.encode("utf-8", "surrogatepass")
                    elif isinstance(v, bytes):
                        if _is_pickle(v):
                            b = pickle_strings(v, budget) or b""
                        else:
                            try:
                                b = v.decode("utf-8").encode("utf-8")
                            except UnicodeDecodeError:
                                continue
                    else:
                        continue
                    if b and budget.take(len(b)):
                        out.append(b)
                if cells > MAX_CELLS:
                    break
        con.close()
    except (sqlite3.Error, ValueError, MemoryError):
        pass
    return b"\n".join(out) if out else None


def _walk(data: bytes, where: str, depth: int, budget: _Budget, pdf_text: bool,
          normalize: bool = False, m71: bool = False, skip_bn: bool | None = None) -> Iterator[tuple[str, bytes]]:
    """m71: pickle·SQLite 보기, skip_bn: 이진 원본 정규화 끄기(기본은 m71 과 같음)."""
    skip_bn = m71 if skip_bn is None else skip_bn
    yield where, data
    binary = skip_bn and data.startswith(_BINARY_MAGIC)
    if not binary:
        yield from _text_views(data, where, budget, normalize)
    if m71 and depth < MAX_DEPTH:
        if _is_pickle(data):
            t = pickle_strings(data, budget)
            if t is not None:
                yield f"{where}!pickle", t
                yield from _text_views(t, f"{where}!pickle", budget, normalize)
        elif data.startswith(b"SQLite format 3\x00"):
            t = sqlite_text(data, budget)
            if t is not None:
                yield f"{where}!sqlite", t
                yield from _text_views(t, f"{where}!sqlite", budget, normalize)
    if normalize:
        alt = alt_text(data)
        if alt is not None:
            enc, txt = alt
            yield f"{where}|{enc}", txt
            yield from _text_views(txt, f"{where}|{enc}", budget, normalize)
    if depth >= MAX_DEPTH:
        return
    if data[:4] == b"PK\x03\x04":
        for name, sub in _zip_members(data, budget):
            yield from _walk(sub, f"{where}!{name}", depth + 1, budget, pdf_text, normalize, m71, skip_bn)
    elif data[:2] == b"\x1f\x8b":
        out = _inflate(data, 16 + zlib.MAX_WBITS, budget)
        if out is not None:
            yield from _walk(out, f"{where}!gz", depth + 1, budget, pdf_text, normalize, m71, skip_bn)
    elif data[:5] == b"%PDF-":
        for name, sub in _pdf_streams(data, budget):
            yield from _walk(sub, f"{where}!{name}", depth + 1, budget, pdf_text, normalize, m71, skip_bn)
        if pdf_text:
            # 한국어 PDF 는 스트림을 풀어도 글리프 번호뿐이다. ToUnicode 로 본문을 되살린 보기를 더한다(M3)
            text = extract_text(data, lambda raw: _inflate(raw, zlib.MAX_WBITS, budget))
            if text.strip():
                yield f"{where}!text", text.encode("utf-8")


def decode_all(files, changed, pdf_text: bool = True, normalize: bool = False,
               m71: bool = False, skip_bn: bool | None = None) -> dict[str, list[tuple[str, bytes]]]:
    """바뀐 파일마다 보기 목록. 게이트가 한 번 풀어 내용 규칙들이 나눠 쓴다."""
    return {p: list(views(files.get(p, b""), p, pdf_text=pdf_text, normalize=normalize, m71=m71, skip_bn=skip_bn))
            for p in changed}
