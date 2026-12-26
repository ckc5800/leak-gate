"""개인 문서 규칙: 한 파일 안에 실제 사람을 특정하는 정보가 2종 이상 같이 나오면 막는다.

종류: 휴대폰 번호, 주민등록번호, 이메일, 도로명 주소. 한 종류만 있는 파일(README 의 연락처 이메일,
코드의 전화번호 예시)은 통과시킨다. 이름은 잡지 않는다(한국어 이름은 일반 단어와 구별이 어렵다).
require_strong 이면 2종 중 하나는 휴대폰이나 주민번호여야 한다(주소+이메일만으로는 막지 않음, README M3).

주민번호 검증번호(체크섬) 확인은 스위치로 두고 A/B 로 정한다(README M3).
보고에는 종류만 남기고 값은 남기지 않는다.
"""
from __future__ import annotations

import re
from typing import Iterator, Mapping, Sequence

from ..case import Finding
from .decode import views

# 정규식 맨 앞에 lookbehind 나 반복되는 글자 묶음이 오면 파이썬 re 의 빠른 검색이 꺼진다(M2 의 IP 패턴과 같은 문제).
# 그래서 짧은 고정 부분으로 후보를 찾고, 경계와 전체 모양은 후보 주변에서만 확인한다(README M3).

# 휴대폰: 010-0000-1234, 010.0000.1234, 010 0000 1234, 01000001234. 가운데를 *로 가린 예시는 숫자가 아니라 안 걸린다.
# 앞뒤로 숫자나 '숫자.' '.숫자' 가 더 이어지면 표의 숫자열로 본다(공개 보고서 표에서 실제로 걸렸던 모양)
_PHONE_C = re.compile(r"01[016789][-. ]?[0-9]{3,4}[-. ]?[0-9]{4}")
# M3.1(홀드아웃 v1 보완): 국제 표기(+82 10-…, +82 (0)10 …)와 구분자 앞뒤 공백(010 - 0000 - 1234)
_PHONE_X = re.compile(r"(?:\+82[ -]?(?:\(0\)[ -]?)?|0)1[016789](?: ?[-.] ?| )?[0-9]{3,4}(?: ?[-.] ?| )?[0-9]{4}")
# 주민번호: 생년월일 6자리 '-' 성별 1자리(1~8) + 6자리. 구분자는 '-' 만 본다(구분자 없는 13자리는 타임스탬프와 겹친다)
_RRN_C = re.compile(r"-[1-8][0-9]{6}")
RRN = re.compile(r"([0-9]{2})(0[1-9]|1[0-2])(0[1-9]|[12][0-9]|3[01])-([1-8])([0-9]{6})")
EMAIL = re.compile(r"(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]+@([A-Za-z0-9-]+\.)+[A-Za-z]{2,}(?![A-Za-z])")
# EMAIL 이 일치하려면 반드시 이 모양이 있다(상위집합). 점 뒤 글자까지 요구했다가 @a.1-.com 꼴을 놓친 적이 있다
_AT_C = re.compile(r"@[A-Za-z0-9-]+\.")
_EMAIL_SKIP = re.compile(r"@(?:[A-Za-z0-9-]+\.)*(?:example\.(?:com|org|net)|test|localhost|invalid)$|^(?:no-?reply|noreply)@", re.I)
# 도로명 주소: 시·도 + 시·군·구 + 로·길 + 번호, 또는 영문 표기(12 Yesi-ro, Gasang-gu)
_ROAD_C = re.compile(r"[로길] ?[0-9]")
ADDR_KO = re.compile(r"[가-힣]{1,10}(?:시|도)\s*[가-힣]{1,10}(?:시|군|구)\s*(?:[가-힣]{1,10}(?:구|동|읍|면)\s*)?[가-힣0-9]{1,15}(?:로|길)\s*[0-9]{1,4}")
_EN_ROAD_C = re.compile(r"-(?:ro|gil|daero)\b")
ADDR_EN = re.compile(r"\b[0-9]{1,4}\s*,?\s*[A-Za-z]+-(?:ro|gil|daero)\b[^\n]{0,40}?\b[A-Za-z]+-(?:gu|gun|si)\b")

KINDS = ("phone", "rrn", "email", "address")
# 개인에게만 붙는 강한 신호. 주소·이메일은 기관 판권면에도 같이 나온다
STRONG = frozenset({"phone", "rrn"})


def _digit(t: str, i: int) -> bool:
    return 0 <= i < len(t) and "0" <= t[i] <= "9"


def has_phone(t: str, intl: bool = False) -> bool:
    if _scan_phone(t, _PHONE_C):
        return True
    return intl and _scan_phone(t, _PHONE_X)


def _scan_phone(t: str, pat: re.Pattern) -> bool:
    # finditer 는 버린 후보와 겹쳐 시작하는 진짜 번호를 건너뛴다("011-0115773 6302" 안의 "01157736302").
    # 후보 안에 구분자가 있어 그 뒤에서 번호가 시작할 수 있으므로, 버리면 바로 다음 글자부터 다시 찾는다
    pos = 0
    while (m := pat.search(t, pos)) is not None:
        s, e = m.span()
        pos = s + 1
        if _digit(t, s - 1) or (s >= 2 and t[s - 1] == "." and _digit(t, s - 2)):
            continue
        if _digit(t, e) or (e < len(t) and t[e] == "." and _digit(t, e + 1)):
            continue
        return True
    return False


def rrn_candidates(t: str):
    # 후보('-' + 7자리) 안에 '-' 가 다시 나올 수 없어 겹친 후보를 건너뛸 일이 없다
    for m in _RRN_C.finditer(t):
        s, e = m.span()
        if s < 6 or _digit(t, s - 7) or _digit(t, e):
            continue
        r = RRN.fullmatch(t, s - 6, e)
        if r:
            yield "".join(r.groups())


def has_email(t: str) -> bool:
    """'@도메인.' 후보를 먼저 찾고 그 앞 64자(이메일 앞부분의 규격상 최대 길이) 안에서만 전체 모양을 본다."""
    for c in _AT_C.finditer(t):
        at = c.start()
        for m in EMAIL.finditer(t, max(0, at - 64), at + 256):
            if m.start() <= at < m.end() and not _EMAIL_SKIP.search(m.group()):
                return True
    return False


# 후보 앞쪽을 얼마나 볼지. 짧게 잡았다가 긴 도로명(Jungbalsan-ro)을 놓친 적이 있다
_WIN = 80


def has_address(t: str) -> bool:
    for m in _ROAD_C.finditer(t):
        if ADDR_KO.search(t, max(0, m.start() - _WIN), m.end() + 4):
            return True
    for m in _EN_ROAD_C.finditer(t):
        if ADDR_EN.search(t, max(0, m.start() - _WIN), m.end() + 60):
            return True
    return False


def rrn_checksum_ok(digits: str) -> bool:
    w = [2, 3, 4, 5, 6, 7, 8, 9, 2, 3, 4, 5]
    s = sum(int(d) * k for d, k in zip(digits[:12], w))
    return (11 - s % 11) % 10 == int(digits[12])


def kinds_in(text: str, rrn_checksum: bool = False, phone_intl: bool = False) -> set[str]:
    found: set[str] = set()
    if has_phone(text, phone_intl):
        found.add("phone")
    for digits in rrn_candidates(text):
        if not rrn_checksum or rrn_checksum_ok(digits):
            found.add("rrn")
            break
    if has_email(text):
        found.add("email")
    if has_address(text):
        found.add("address")
    return found


def texty(v: bytes) -> bool:
    """텍스트로 보이는 보기인가(M7.1): 앞 4KB 에 NUL 이 없고 UTF-8 로 읽히지 않는 바이트가 2% 이하."""
    if not v or 0 in v[:4096]:
        return False
    head = v[:65536]
    bad = len(head) - len(head.decode("utf-8", errors="ignore").encode("utf-8"))
    return bad <= 0.02 * len(head)


def _texts(data: bytes, where: str, decode: bool, pdf_text: bool, pre, text_only: bool = False) -> Iterator[str]:
    if pre is not None:
        it = pre[where]
    else:
        it = views(data, where, pdf_text=pdf_text) if decode else [(where, data)]
    for _, v in it:
        if text_only and not texty(v):
            continue  # 이진 보기의 우연한 전화·이메일 모양(wav·dll·PDF 스트림)은 세지 않는다
        yield v.decode("utf-8", errors="ignore")


def check_personal(
    files: Mapping[str, bytes],
    changed: Sequence[str],
    decode: bool = True,
    pdf_text: bool = True,
    rrn_checksum: bool = False,
    min_kinds: int = 2,
    require_strong: bool = True,
    pre: Mapping[str, list[tuple[str, bytes]]] | None = None,
    phone_intl: bool = False,
    text_only: bool = False,
) -> list[Finding]:
    """pre 를 주면 그 보기를 쓴다(게이트가 파일을 한 번만 풀어 내용 규칙끼리 나눠 쓰도록)."""
    out: list[Finding] = []
    for p in changed:
        found: set[str] = set()
        for t in _texts(files.get(p, b""), p, decode, pdf_text, pre, text_only):
            found |= kinds_in(t, rrn_checksum, phone_intl)
            if len(found) == len(KINDS):
                break
        if len(found) >= min_kinds and (not require_strong or found & STRONG):
            out.append(Finding("personal_document", p, ",".join(k for k in KINDS if k in found)))
    return out
