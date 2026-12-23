"""PDF 본문 텍스트 복원(의존성 없음). 게이트용이라 배치·서식은 버리고 글자만 되살린다.

한국어 PDF 는 본문이 글자 코드가 아니라 글리프 번호로 들어 있다. 글꼴마다 붙은
ToUnicode 표(CMap)를 읽어 글리프 번호를 유니코드로 되돌린다. 표가 없으면 글꼴 인코딩 이름으로 푼다.
- UniKS-UCS2-H / UniKS-UTF16-H: 코드가 곧 UTF-16BE
- KSCpc-EUC-H / KSC-EUC-H: 코드가 곧 EUC-KR(cp949)
- 단순 글꼴(Type1·TrueType)에 표가 없으면 latin-1 로 읽는다(영문은 이걸로 충분)

다루지 않는 것(README M3): 암호화된 PDF, Flate 외 압축 필터(LZW·A85 등)로 묶인 본문, 스캔 이미지(OCR 필요).
"""
from __future__ import annotations

import re
from typing import Callable, Optional

Inflate = Callable[[bytes], Optional[bytes]]

_OBJ = re.compile(rb"(\d+)\s+(\d+)\s+obj\b")
_REF = rb"(\d+)\s+\d+\s+R"
_WS = b" \t\r\n\x0c\x00"
_DELIM = b"()<>[]{}/%"
MAX_FORM_DEPTH = 3


# ---------- 객체 ----------

def _objects(data: bytes, inflate: Inflate) -> dict[int, tuple[bytes, Optional[bytes]]]:
    """객체 번호 -> (사전 바이트, 풀린 스트림 또는 None). 뒤에 나온 같은 번호가 이긴다(증분 갱신)."""
    objs: dict[int, tuple[bytes, Optional[bytes]]] = {}
    raw_streams: dict[int, tuple[bytes, bytes]] = {}
    for m in _OBJ.finditer(data):
        num = int(m.group(1))
        start = m.end()
        end = data.find(b"endobj", start)
        st = data.find(b"stream", start)
        if st != -1 and (end == -1 or st < end) and not data[st - 3:st] == b"end":
            head = data[start:st]
            body_start = st + 6
            if data[body_start:body_start + 2] == b"\r\n":
                body_start += 2
            elif data[body_start:body_start + 1] in (b"\n", b"\r"):
                body_start += 1
            ln = re.search(rb"/Length\s+(\d+)(?!\s+\d+\s+R)", head)
            body_end = -1
            if ln:
                cand = body_start + int(ln.group(1))
                if data[cand:cand + 12].lstrip(b"\r\n ").startswith(b"endstream"):
                    body_end = cand
            if body_end == -1:
                body_end = data.find(b"endstream", body_start)
                if body_end == -1:
                    continue
            raw_streams[num] = (head, data[body_start:body_end])
            objs[num] = (head, None)
        else:
            objs[num] = (data[start:end if end != -1 else len(data)], None)
    for num, (head, raw) in raw_streams.items():
        objs[num] = (head, _decode_stream(head, raw, inflate))
    # 객체 스트림(PDF 1.5+): 글꼴·페이지 사전이 압축돼 들어 있는 경우가 많다
    for num, (head, body) in list(objs.items()):
        if body is None or not re.search(rb"/Type\s*/ObjStm", head):
            continue
        n = _int(head, b"N")
        first = _int(head, b"First")
        if n is None or first is None:
            continue
        nums = [int(x) for x in body[:first].split()[: 2 * n]]
        pairs = list(zip(nums[0::2], nums[1::2]))
        for i, (onum, off) in enumerate(pairs):
            a = first + off
            b = first + pairs[i + 1][1] if i + 1 < len(pairs) else len(body)
            objs.setdefault(onum, (body[a:b], None))
    return objs


def _int(d: bytes, key: bytes) -> Optional[int]:
    m = re.search(rb"/" + key + rb"\s+(\d+)", d)
    return int(m.group(1)) if m else None


def _decode_stream(head: bytes, raw: bytes, inflate: Inflate) -> Optional[bytes]:
    m = re.search(rb"/Filter\s*(/[A-Za-z0-9]+|\[[^\]]*\])", head)
    if not m:
        return raw
    names = re.findall(rb"/([A-Za-z0-9]+)", m.group(1))
    if names not in ([b"FlateDecode"], [b"Fl"]):
        return None  # 이미지 필터(DCT·JPX·CCITT·JBIG2)나 여러 겹 필터는 본문이 아니거나 다루지 않는다
    if re.search(rb"/Predictor\s+(1[0-5])", head):
        return None  # 예측자 붙은 스트림은 본문이 아니다(xref·이미지)
    return inflate(raw)


def _dict_at(d: bytes, key: bytes, objs) -> Optional[bytes]:
    """/Key 값이 인라인 사전이면 그 바이트, 참조면 대상 객체 사전."""
    m = re.search(rb"/" + key + rb"(?![A-Za-z0-9])\s*", d)
    if not m:
        return None
    rest = d[m.end():]
    if rest.startswith(b"<<"):
        return _balanced(rest)
    r = re.match(_REF, rest)
    if r and int(r.group(1)) in objs:
        return objs[int(r.group(1))][0]
    return None


def _balanced(s: bytes) -> bytes:
    depth = 0
    i = 0
    while i < len(s) - 1:
        two = s[i:i + 2]
        if two == b"<<":
            depth += 1
            i += 2
            continue
        if two == b">>":
            depth -= 1
            i += 2
            if depth == 0:
                return s[:i]
            continue
        i += 1
    return s


def _name_refs(d: Optional[bytes]) -> dict[bytes, int]:
    if not d:
        return {}
    return {m.group(1): int(m.group(2)) for m in re.finditer(rb"/([^\s/<>\[\]()]+)\s+(\d+)\s+\d+\s+R", d)}


# ---------- 글꼴 ----------

class Font:
    def __init__(self, cmap: dict[bytes, str], spans: list[tuple[int, bytes, bytes]], kind: str):
        self.cmap = cmap
        self.spans = spans  # (길이, 하한, 상한)
        self.kind = kind     # cmap | utf16 | euckr | latin1

    def decode(self, s: bytes) -> str:
        if self.kind == "utf16":
            return s.decode("utf-16-be", errors="ignore")
        if self.kind == "euckr":
            return s.decode("cp949", errors="ignore")
        if self.kind == "latin1":
            return s.decode("latin-1")
        out = []
        i = 0
        lens = sorted({n for n, _, _ in self.spans}) or [1]
        while i < len(s):
            n = lens[0]
            for ln, lo, hi in self.spans:
                c = s[i:i + ln]
                if len(c) == ln and lo <= c <= hi:
                    n = ln
                    break
            c = s[i:i + n]
            out.append(self.cmap.get(c, ""))
            i += n
        return "".join(out)


def _hex(b: bytes) -> bytes:
    h = re.sub(rb"[^0-9A-Fa-f]", b"", b)
    if len(h) % 2:
        h += b"0"
    return bytes.fromhex(h.decode())


def _u16(b: bytes) -> str:
    return b.decode("utf-16-be", errors="ignore")


def parse_cmap(text: bytes) -> tuple[dict[bytes, str], list[tuple[int, bytes, bytes]]]:
    cmap: dict[bytes, str] = {}
    spans: list[tuple[int, bytes, bytes]] = []
    for blk in re.findall(rb"begincodespacerange(.*?)endcodespacerange", text, re.S):
        for lo, hi in re.findall(rb"<([0-9A-Fa-f\s]+)>\s*<([0-9A-Fa-f\s]+)>", blk):
            lo_b, hi_b = _hex(lo), _hex(hi)
            spans.append((len(lo_b), lo_b, hi_b))
    for blk in re.findall(rb"beginbfchar(.*?)endbfchar", text, re.S):
        for src, dst in re.findall(rb"<([0-9A-Fa-f\s]+)>\s*<([0-9A-Fa-f\s]*)>", blk):
            cmap[_hex(src)] = _u16(_hex(dst))
    for blk in re.findall(rb"beginbfrange(.*?)endbfrange", text, re.S):
        for m in re.finditer(rb"<([0-9A-Fa-f\s]+)>\s*<([0-9A-Fa-f\s]+)>\s*(<[0-9A-Fa-f\s]*>|\[[^\]]*\])", blk):
            lo, hi = _hex(m.group(1)), _hex(m.group(2))
            n = len(lo)
            a, b = int.from_bytes(lo, "big"), int.from_bytes(hi, "big")
            if b - a > 0xFFFF:
                continue
            dst = m.group(3)
            if dst.startswith(b"["):
                items = re.findall(rb"<([0-9A-Fa-f\s]*)>", dst)
                for k, it in enumerate(items[: b - a + 1]):
                    cmap[(a + k).to_bytes(n, "big")] = _u16(_hex(it))
            else:
                base = _hex(dst[1:-1])
                if not base:
                    continue
                head, last = base[:-2], int.from_bytes(base[-2:], "big") if len(base) >= 2 else base[-1]
                for k in range(b - a + 1):
                    v = last + k
                    cmap[(a + k).to_bytes(n, "big")] = _u16(head + (v & 0xFFFF).to_bytes(2, "big"))
    key_lens = {len(k) for k in cmap}
    if cmap and not key_lens <= {n for n, _, _ in spans}:
        # 코드 공간은 2바이트로 선언하고 항목은 1바이트로 적은 표가 실제로 있다(Type3 글꼴). 항목 길이를 믿는다
        spans = [(n, b"\x00" * n, b"\xff" * n) for n in sorted(key_lens)]
    return cmap, spans


# 글리프 이름 -> 글자. 표가 없는 단순 글꼴의 /Differences 용. uniXXXX 와 영문 기본 이름만 다룬다
_GLYPH = {**{c: c for c in "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"},
          **{n: str(i) for i, n in enumerate("zero one two three four five six seven eight nine".split())},
          "space": " ", "period": ".", "comma": ",", "hyphen": "-", "at": "@", "colon": ":",
          "slash": "/", "underscore": "_", "parenleft": "(", "parenright": ")", "percent": "%"}


def _differences(enc: bytes) -> dict[bytes, str]:
    m = re.search(rb"/Differences\s*\[([^\]]*)\]", enc)
    if not m:
        return {}
    out: dict[bytes, str] = {}
    code = 0
    for tok in re.findall(rb"\d+|/[^\s/\[\]]+", m.group(1)):
        if tok[:1] != b"/":
            code = int(tok)
            continue
        name = tok[1:].decode("latin-1")
        ch = _GLYPH.get(name)
        if ch is None and re.fullmatch(r"uni[0-9A-Fa-f]{4}", name):
            ch = chr(int(name[3:], 16))
        if ch is not None and code < 256:
            out[bytes([code])] = ch
        code += 1
    return out


def _font(fd: bytes, objs) -> Font:
    type0 = bool(re.search(rb"/Subtype\s*/Type0", fd))
    tu = re.search(rb"/ToUnicode\s+" + _REF, fd)
    if tu and int(tu.group(1)) in objs and objs[int(tu.group(1))][1] is not None:
        cmap, spans = parse_cmap(objs[int(tu.group(1))][1])
        if cmap:
            if not type0:
                spans = [(1, b"\x00", b"\xff")]  # 단순 글꼴 코드는 항상 1바이트
            return Font(cmap, spans, "cmap")
    if not type0:
        enc = _dict_at(fd, b"Encoding", objs)
        diff = _differences(enc) if enc else {}
        if diff:
            base = {bytes([i]): chr(i) for i in range(32, 127)}
            return Font({**base, **diff}, [(1, b"\x00", b"\xff")], "cmap")
    enc = re.search(rb"/Encoding\s*/([A-Za-z0-9-]+)", fd)
    name = enc.group(1) if enc else b""
    if b"UCS2" in name or b"UTF16" in name:
        return Font({}, [], "utf16")
    if b"EUC" in name or name.startswith(b"KSC"):
        return Font({}, [], "euckr")
    if type0:
        # Identity-H 인데 표가 없음. Adobe-Korea1 같은 CID 모음이면 Adobe 의 CID->유니코드 표가 있어야 풀린다(복원 불가)
        return Font({}, [(2, b"\x00\x00", b"\xff\xff")], "cmap")
    return Font({}, [], "latin1")


# ---------- 내용 스트림 ----------

def _lit_string(s: bytes, i: int) -> tuple[bytes, int]:
    """s[i] == '(' 에서 시작하는 리터럴 문자열. (바이트, 다음 위치)"""
    out = bytearray()
    depth = 1
    i += 1
    esc = {ord("n"): 10, ord("r"): 13, ord("t"): 9, ord("b"): 8, ord("f"): 12}
    while i < len(s):
        c = s[i]
        if c == 0x5C:  # 백슬래시
            i += 1
            if i >= len(s):
                break
            c = s[i]
            if c in esc:
                out.append(esc[c])
                i += 1
            elif 0x30 <= c <= 0x37:
                j = i
                while j < len(s) and j < i + 3 and 0x30 <= s[j] <= 0x37:
                    j += 1
                out.append(int(s[i:j], 8) & 0xFF)
                i = j
            elif c in (10, 13):
                i += 1
                if c == 13 and i < len(s) and s[i] == 10:
                    i += 1
            else:
                out.append(c)
                i += 1
            continue
        if c == 0x28:
            depth += 1
        elif c == 0x29:
            depth -= 1
            if depth == 0:
                return bytes(out), i + 1
        out.append(c)
        i += 1
    return bytes(out), i


def _tokens(s: bytes):
    """(종류, 값) 토큰. 종류: str, num, name, op, arr_open, arr_close."""
    i, n = 0, len(s)
    while i < n:
        c = s[i]
        if c in _WS:
            i += 1
        elif c == 0x25:  # % 주석
            j = s.find(b"\n", i)
            i = n if j == -1 else j + 1
        elif c == 0x28:
            v, i = _lit_string(s, i)
            yield "str", v
        elif c == 0x3C:
            if s[i + 1:i + 2] == b"<":
                yield "op", b"<<"
                i += 2
            else:
                j = s.find(b">", i)
                j = n if j == -1 else j
                yield "str", _hex(s[i + 1:j])
                i = j + 1
        elif c == 0x3E:
            i += 2 if s[i + 1:i + 2] == b">" else 1
        elif c == 0x5B:
            yield "arr_open", None
            i += 1
        elif c == 0x5D:
            yield "arr_close", None
            i += 1
        elif c == 0x2F:
            j = i + 1
            while j < n and s[j] not in _WS and s[j] not in _DELIM:
                j += 1
            yield "name", s[i + 1:j]
            i = j
        else:
            j = i
            while j < n and s[j] not in _WS and s[j] not in _DELIM:
                j += 1
            if j == i:
                i += 1
                continue
            w = s[i:j]
            i = j
            try:
                yield "num", float(w)
                continue
            except ValueError:
                pass
            if w == b"BI":  # 인라인 이미지: ID 와 EI 사이 이진 데이터를 건너뛴다
                k = s.find(b"ID", i)
                e = re.compile(rb"\sEI(?=[\s]|$)").search(s, k + 2 if k != -1 else i)
                i = e.end() if e else n
                continue
            yield "op", w


def _run(content: bytes, fonts: dict[bytes, Font], xobjs: dict[bytes, int], objs, out: list[str], depth: int) -> None:
    font: Optional[Font] = None
    ops: list = []
    arr: Optional[list] = None
    last_y: Optional[float] = None

    def emit(sv: bytes) -> None:
        if font is not None:
            out.append(font.decode(sv))
        else:
            out.append(sv.decode("latin-1"))

    for kind, v in _tokens(content):
        if kind == "arr_open":
            arr = []
            continue
        if kind == "arr_close":
            ops.append(("arr", arr or []))
            arr = None
            continue
        if arr is not None:
            arr.append((kind, v))
            continue
        if kind != "op":
            ops.append((kind, v))
            continue
        if v == b"Tf":
            names = [x for k, x in ops if k == "name"]
            if names:
                font = fonts.get(names[-1])
        elif v == b"Tj" or v == b"'" or v == b'"':
            if v != b"Tj":
                out.append("\n")
            strs = [x for k, x in ops if k == "str"]
            if strs:
                emit(strs[-1])
        elif v == b"TJ":
            arrs = [x for k, x in ops if k == "arr"]
            if arrs:
                for k2, x in arrs[-1]:
                    if k2 == "str":
                        emit(x)
                    elif k2 == "num" and x < -250:
                        out.append(" ")
        elif v in (b"Td", b"TD"):
            nums = [x for k, x in ops if k == "num"]
            if len(nums) >= 2 and nums[-1] != 0:
                out.append("\n")
        elif v == b"Tm":
            nums = [x for k, x in ops if k == "num"]
            if len(nums) >= 6:
                if last_y is not None and nums[-1] != last_y:
                    out.append("\n")
                last_y = nums[-1]
        elif v == b"T*":
            out.append("\n")
        elif v == b"Do" and depth < MAX_FORM_DEPTH:
            names = [x for k, x in ops if k == "name"]
            if names and names[-1] in xobjs:
                num = xobjs[names[-1]]
                fd, body = objs.get(num, (b"", None))
                if body is not None and re.search(rb"/Subtype\s*/Form", fd):
                    f2, x2 = _resources(fd, objs, fonts, xobjs)
                    _run(body, f2, x2, objs, out, depth + 1)
        ops = []


def _resources(d: bytes, objs, inherit_fonts=None, inherit_xobjs=None):
    res = _dict_at(d, b"Resources", objs)
    if res is None:
        return dict(inherit_fonts or {}), dict(inherit_xobjs or {})
    fonts = {}
    for name, num in _name_refs(_dict_at(res, b"Font", objs)).items():
        if num in objs:
            fonts[name] = _font(objs[num][0], objs)
    xobjs = _name_refs(_dict_at(res, b"XObject", objs))
    return fonts, xobjs


def _page_resources(pd: bytes, objs, seen=0):
    if re.search(rb"/Resources", pd) or seen > 10:
        return _resources(pd, objs)
    par = re.search(rb"/Parent\s+" + _REF, pd)
    if par and int(par.group(1)) in objs:
        return _page_resources(objs[int(par.group(1))][0], objs, seen + 1)
    return {}, {}


def extract_text(data: bytes, inflate: Inflate) -> str:
    """PDF 바이트에서 본문 텍스트. 실패하면 빈 문자열."""
    if data[:5] != b"%PDF-":
        return ""
    try:
        objs = _objects(data, inflate)
    except (ValueError, RecursionError):
        return ""
    out: list[str] = []
    for num in sorted(objs):
        d, _ = objs[num]
        if not re.search(rb"/Type\s*/Page(?![A-Za-z])", d):
            continue
        fonts, xobjs = _page_resources(d, objs)
        c = re.search(rb"/Contents\s*(\[[^\]]*\]|\d+\s+\d+\s+R)", d)
        if not c:
            continue
        parts: list[bytes] = []
        for r in re.findall(_REF, c.group(1)):
            head, body = objs.get(int(r), (b"", None))
            if body is not None:
                parts.append(body)
            elif head.strip().startswith(b"["):
                # /Contents 가 '스트림 참조 배열'을 담은 객체를 가리키는 경우
                parts.extend(objs[int(x)][1] or b"" for x in re.findall(_REF, head) if int(x) in objs)
        content = b"\n".join(parts)
        try:
            _run(content, fonts, xobjs, objs, out, 0)
        except (ValueError, IndexError, RecursionError):
            continue
        out.append("\n\f")
    return "".join(out)
