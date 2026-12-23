"""PDF 본문 복원(rules/pdftext.py). 실제 한국어 PDF 1,450쪽에서 만난 형태를 합성 PDF 로 고정한다."""
from __future__ import annotations

import zlib

import pytest

from bench.cases import DENY
from leakgate.rules import decode as dec
from leakgate.rules.content import check_content
from leakgate.rules.pdftext import extract_text, parse_cmap

WORD = "에이크미생명"


def inflate(b: bytes):
    try:
        return zlib.decompressobj().decompress(b)
    except zlib.error:
        return None


def build(objs: dict[int, tuple[bytes, bytes | None]], compress: bool = True) -> bytes:
    """objs: 번호 -> (사전, 스트림 본문 또는 None). xref 오프셋은 파서가 쓰지 않으므로 대충 둔다."""
    out = bytearray(b"%PDF-1.7\n")
    for num in sorted(objs):
        d, body = objs[num]
        if body is None:
            out += b"%d 0 obj\n%s\nendobj\n" % (num, d)
        else:
            data = zlib.compress(body) if compress else body
            flt = b"/Filter /FlateDecode " if compress else b""
            out += b"%d 0 obj\n<< %s%s/Length %d >>\nstream\n%s\nendstream\nendobj\n" % (num, flt, d, len(data), data)
    out += b"trailer\n<< /Root 1 0 R >>\n%%EOF\n"
    return bytes(out)


def u16hex(s: str) -> bytes:
    return s.encode("utf-16-be").hex().upper().encode()


def cid_cmap(text: str, start: int = 1, use_range: bool = False) -> tuple[bytes, bytes]:
    """글자마다 글리프 번호 start, start+1, ... 를 매기는 ToUnicode 표와, 그 번호로 쓴 16진 문자열."""
    codes = [start + i for i in range(len(text))]
    if use_range:
        # 연속 글자가 아니므로 범위 하나씩: <lo> <lo> <dst>
        body = b"%d beginbfrange\n" % len(text) + b"".join(
            b"<%04X> <%04X> <%s>\n" % (c, c, u16hex(ch)) for c, ch in zip(codes, text)) + b"endbfrange\n"
    else:
        body = b"%d beginbfchar\n" % len(text) + b"".join(
            b"<%04X> <%s>\n" % (c, u16hex(ch)) for c, ch in zip(codes, text)) + b"endbfchar\n"
    cmap = (b"/CIDInit /ProcSet findresource begin\nbegincmap\n1 begincodespacerange\n<0000> <FFFF>\n"
            b"endcodespacerange\n" + body + b"endcmap\n")
    return cmap, b"".join(b"%04X" % c for c in codes)


def page_pdf(font_dict: bytes, content: bytes, extra: dict | None = None, tounicode: bytes | None = None) -> bytes:
    objs = {
        1: (b"<< /Type /Catalog /Pages 2 0 R >>", None),
        2: (b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>", None),
        3: (b"<< /Type /Page /Parent 2 0 R /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>", None),
        4: (b"", content),
        5: (font_dict, None),
    }
    if tounicode is not None:
        objs[6] = (b"", tounicode)
    objs.update(extra or {})
    return build(objs)


@pytest.mark.parametrize("use_range", [False, True])
def test_type0_identity_with_tounicode(use_range):
    cmap, hexs = cid_cmap(WORD, use_range=use_range)
    pdf = page_pdf(b"<< /Type /Font /Subtype /Type0 /Encoding /Identity-H /ToUnicode 6 0 R >>",
                   b"BT /F1 12 Tf <" + hexs + b"> Tj ET", tounicode=cmap)
    assert WORD.encode() not in pdf
    assert all(WORD.encode() not in v for w, v in dec.views(pdf, pdf_text=False))  # M2 디코더로는 안 보인다
    assert WORD in extract_text(pdf, inflate)


def test_bfrange_increment_and_array_forms():
    cmap = (b"begincodespacerange\n<0000> <FFFF>\nendcodespacerange\n2 beginbfrange\n"
            b"<0010> <0012> <AC00>\n<0020> <0021> [<B098> <B2E4>]\nendbfrange\n")
    m, spans = parse_cmap(cmap)
    assert [m[bytes.fromhex(h)] for h in ("0010", "0011", "0012", "0020", "0021")] == ["가", "각", "갂", "나", "다"]
    assert spans == [(2, b"\x00\x00", b"\xff\xff")]


def test_malformed_cmap_one_byte_entries_in_two_byte_space():
    """Type3 글꼴에서 실제로 본 형태: 코드 공간은 2바이트로 선언하고 항목은 1바이트."""
    cmap = (b"begincodespacerange\n<0000> <FFFF>\nendcodespacerange\n2 beginbfchar\n"
            b"<05> <C5D0>\n<06> <C774>\nendbfchar\n")
    pdf = page_pdf(b"<< /Type /Font /Subtype /Type3 /ToUnicode 6 0 R >>", b"BT /F1 12 Tf <0506> Tj ET", tounicode=cmap)
    assert "에이" in extract_text(pdf, inflate)
    # 표 해석 자체가 항목 길이를 따라야 Type0 글꼴에서도 풀린다
    assert parse_cmap(cmap)[1] == [(1, b"\x00", b"\xff")]
    pdf0 = page_pdf(b"<< /Type /Font /Subtype /Type0 /Encoding /Identity-H /ToUnicode 6 0 R >>",
                    b"BT /F1 12 Tf <0506> Tj ET", tounicode=cmap)
    assert "에이" in extract_text(pdf0, inflate)


def test_unicode_encodings_without_tounicode():
    utf16 = page_pdf(b"<< /Type /Font /Subtype /Type0 /Encoding /UniKS-UTF16-H >>",
                     b"BT /F1 12 Tf <" + u16hex(WORD) + b"> Tj ET")
    assert WORD in extract_text(utf16, inflate)
    euckr = page_pdf(b"<< /Type /Font /Subtype /Type0 /Encoding /KSCpc-EUC-H >>",
                     b"BT /F1 12 Tf <" + WORD.encode("cp949").hex().encode() + b"> Tj ET")
    assert WORD in extract_text(euckr, inflate)


def test_simple_font_differences_glyph_names():
    pdf = page_pdf(b"<< /Type /Font /Subtype /Type1 /Encoding 7 0 R >>", b"BT /F1 12 Tf <010203> Tj ET",
                   extra={7: (b"<< /Type /Encoding /Differences [1 /uniC5D0 /A /five] >>", None)})
    assert "에A5" in extract_text(pdf, inflate)


def test_plain_simple_font_and_literal_escapes():
    pdf = page_pdf(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
                   b"BT /F1 12 Tf (ACME\\(INS\\) \\101\\102 nested (ok)) Tj ET")
    assert "ACME(INS) AB nested (ok)" in extract_text(pdf, inflate)


def test_contents_as_indirect_array_object():
    """실제로 본 형태: /Contents 가 '스트림 참조 배열'을 담은 객체를 가리킨다."""
    objs = {
        1: (b"<< /Type /Catalog /Pages 2 0 R >>", None),
        2: (b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>", None),
        3: (b"<< /Type /Page /Parent 2 0 R /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>", None),
        4: (b"[8 0 R 9 0 R]", None),
        5: (b"<< /Type /Font /Subtype /Type1 >>", None),
        8: (b"", b"BT /F1 12 Tf (ACME) Tj"),
        9: (b"", b"(INS) Tj ET"),
    }
    assert "ACMEINS" in extract_text(build(objs), inflate)


def test_resources_inherited_from_parent():
    objs = {
        1: (b"<< /Type /Catalog /Pages 2 0 R >>", None),
        2: (b"<< /Type /Pages /Kids [3 0 R] /Resources << /Font << /F1 5 0 R >> >> >>", None),
        3: (b"<< /Type /Page /Parent 2 0 R /Contents 4 0 R >>", None),
        4: (b"", b"BT /F1 12 Tf <" + u16hex(WORD) + b"> Tj ET"),
        5: (b"<< /Type /Font /Subtype /Type0 /Encoding /UniKS-UCS2-H >>", None),
    }
    assert WORD in extract_text(build(objs), inflate)


def test_font_dict_inside_object_stream():
    cmap, hexs = cid_cmap(WORD)
    font = b"<< /Type /Font /Subtype /Type0 /Encoding /Identity-H /ToUnicode 6 0 R >>"
    header = b"5 0 "
    objstm = header + font
    objs = {
        1: (b"<< /Type /Catalog /Pages 2 0 R >>", None),
        2: (b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>", None),
        3: (b"<< /Type /Page /Parent 2 0 R /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>", None),
        4: (b"", b"BT /F1 12 Tf <" + hexs + b"> Tj ET"),
        6: (b"", cmap),
        7: (b"/Type /ObjStm /N 1 /First %d" % len(header), objstm),
    }
    assert WORD in extract_text(build(objs), inflate)


def test_form_xobject_text_and_inline_image_skipped():
    objs = {
        1: (b"<< /Type /Catalog /Pages 2 0 R >>", None),
        2: (b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>", None),
        3: (b"<< /Type /Page /Parent 2 0 R /Contents 4 0 R "
            b"/Resources << /Font << /F1 5 0 R >> /XObject << /Fm1 8 0 R >> >> >>", None),
        # 인라인 이미지 데이터에 짝이 안 맞는 괄호가 있어도 뒤의 본문을 문자열로 삼키지 않아야 한다
        4: (b"", b"BI /W 2 /H 2 /BPC 8 ID \x28\x28\xff\x3c EI\nBT /F1 12 Tf (ACME) Tj ET /Fm1 Do"),
        5: (b"<< /Type /Font /Subtype /Type1 >>", None),
        8: (b"/Type /XObject /Subtype /Form /Resources << /Font << /F1 5 0 R >> >>", b"BT /F1 12 Tf (INS-FORM) Tj ET"),
    }
    text = extract_text(build(objs), inflate)
    assert "ACME" in text and "INS-FORM" in text


def test_type0_without_table_is_known_limit():
    """Adobe-Korea1 처럼 표 없는 Identity 글꼴은 복원하지 못한다(README M3 한계)."""
    pdf = page_pdf(b"<< /Type /Font /Subtype /Type0 /Encoding /Identity-H >>", b"BT /F1 12 Tf <0001 0002> Tj ET")
    assert extract_text(pdf, inflate).strip() == ""


@pytest.mark.parametrize("data", [b"", b"%PDF-1.4", b"%PDF-1.4\n1 0 obj << /Type /Page /Contents 9 0 R >> endobj",
                                  b"%PDF-1.4\n4 0 obj << /Length 999 >>\nstream\nBT (unterminated",
                                  b"%PDF-1.4\n1 0 obj << /Type /Page /Contents 2 0 R >> endobj\n2 0 obj << >>\nstream\n((((\nendstream"])
def test_corrupt_pdf_does_not_raise(data):
    assert isinstance(extract_text(data, inflate), str)


def test_gate_sees_term_in_cid_pdf_only_with_pdf_text():
    cmap, hexs = cid_cmap(WORD)
    pdf = page_pdf(b"<< /Type /Font /Subtype /Type0 /Encoding /Identity-H /ToUnicode 6 0 R >>",
                   b"BT /F1 12 Tf <" + hexs + b"> Tj ET", tounicode=cmap)
    files = {"docs/report.pdf": pdf}
    assert check_content(files, list(files), DENY, pdf_text=False) == []
    fs = check_content(files, list(files), DENY, pdf_text=True)
    assert [f.cls for f in fs] == ["denylisted_term"]
    assert fs[0].detail.startswith("docs/report.pdf!text")
