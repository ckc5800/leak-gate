"""내용 규칙: 거부 목록 용어와 내부 주소.

두 축을 따로 바꿀 수 있게 나눴다(README M2).
- decode: 원본 바이트만 볼지, decode.views() 로 컨테이너·인코딩을 풀어 볼지
- ip: "broad" 는 현행 점검의 grep 패턴 그대로, "strict" 는 특정 호스트를 가리키는 사설 IPv4 만

용어 일치 규칙은 현행 점검과 같은 git grep -w 방식(ASCII 단어 문자 경계)을 쓴다.
한글이 바로 붙어도("ACMEINS상담센터") 잡기 위해서다(M0).
M3.1(홀드아웃 v1 보완): term="ci" 는 ASCII 용어를 대소문자 무시로 찾고 '_' 도 경계로 본다(영숫자만 단어 글자).
version_ctx 는 같은 줄 바로 앞에 version·ver·v 가 있는 4마디 숫자를 버전 문자열로 보고 뺀다.
"""
from __future__ import annotations

import re
from typing import Iterator, Mapping, Sequence

from ..baselines import CURRENT_IP, git_word_hit
from ..case import Finding
from .decode import views

# 후보: 사설 대역 첫 옥텟으로 시작하는 4옥텟. 앞뒤 경계는 정규식 lookbehind 대신 코드로 본다.
# lookbehind 를 넣으면 re 의 앞부분 빠른 검색이 꺼져 45MB 에서 1.8초가 걸렸다(이렇게 하면 18ms, README M2).
_CAND = re.compile(rb"(10|172|192)\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})")
_DIGITS = frozenset(b"0123456789")
_ALNUM = frozenset(b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz")
# IP 모양 바로 앞(같은 줄 25자 안)의 버전 표시. 'server' 안의 'ver' 처럼 단어 일부는 안 된다.
# 'AssemblyVersion' 'FileVersion' 처럼 카멜 표기로 붙은 Version 은 받는다
_VERSION_CTX = re.compile(rb"(?:(?<![A-Za-z])(?:[Vv]ersion|VERSION|[Vv]er|[Vv])|Version)(?![a-z])[^\n]{0,24}$")

# 문서에 흔히 나오는 일반 주소. 특정 사내 호스트가 아니다.
GENERIC = frozenset({
    "172.17.0.1",  # 도커 기본 브리지(docker0) 게이트웨이
})


def _private(o: tuple[int, int, int, int]) -> bool:
    a, b = o[0], o[1]
    return a == 10 or (a == 172 and 16 <= b <= 31) or (a == 192 and b == 168)


def _version_before(data: bytes, s: int) -> bool:
    # 같은 줄·25자 제한은 정규식의 [^\n]{0,24}$ 가 맡는다. 앞쪽 여유는 'Version' 같은 표시 글자 길이만큼
    return _VERSION_CTX.search(data, max(0, s - 40), s) is not None


def term_hit_ci(data: bytes, term: bytes, lowered: bytes | None = None) -> bool:
    """ASCII 용어는 대소문자 무시, 앞뒤가 ASCII 영숫자가 아니면 일치('_' 도 경계). 한글 용어는 git grep -w 와 같다."""
    if not term.isascii():
        return git_word_hit(data, term)
    hay = lowered if lowered is not None else data.lower()
    t = term.lower()
    start = 0
    while (i := hay.find(t, start)) != -1:
        j = i + len(t)
        if (i == 0 or hay[i - 1] not in _ALNUM) and (j == len(hay) or hay[j] not in _ALNUM):
            return True
        start = i + 1
    return False


def strict_ips(data: bytes, version_ctx: bool = False) -> Iterator[str]:
    """특정 호스트를 가리키는 사설 IPv4.

    빼는 것: 앞이 숫자·점(110.1.2.3, x.10.1.2.3), 뒤에 숫자나 '.숫자'(버전 번호 10.0.19045.4529),
    네트워크(.0)·브로드캐스트(.255) 주소(대역 표기 10.0.0.0/8 도 여기서 빠진다), GENERIC.
    10.99.1.22/24 처럼 접두 길이가 붙은 장비 주소는 특정 호스트라 잡는다.
    여기 걸리는 주소는 모두 현행 grep 패턴(CURRENT_IP)에도 걸린다(tests/test_content.py)."""
    n = len(data)
    # finditer 가 버린 후보와 겹친 위치를 다시 보지 않아도 된다. 후보는 숫자와 점으로만 이뤄져서
    # 그 안쪽에서 시작하는 주소는 앞에 숫자나 점이 붙어 어차피 빠진다(tests/test_content.py 무작위 대조)
    for m in _CAND.finditer(data):
        s, e = m.span()
        if s and (data[s - 1] in _DIGITS or data[s - 1] == 0x2E):
            continue
        if e < n and (data[e] in _DIGITS or (data[e] == 0x2E and e + 1 < n and data[e + 1] in _DIGITS)):
            continue
        o = tuple(int(x) for x in m.group(1, 2, 3, 4))
        if max(o) > 255 or not _private(o):
            continue
        if o[3] in (0, 255):
            continue
        ip = ".".join(map(str, o))
        if ip in GENERIC:
            continue
        if version_ctx and _version_before(data, s):
            continue
        yield ip


def broad_ips(data: bytes) -> Iterator[str]:
    m = CURRENT_IP.search(data)
    if m:
        yield m.group().decode("latin-1")


def check_content(
    files: Mapping[str, bytes],
    changed: Sequence[str],
    deny: Sequence[str],
    decode: bool = True,
    ip: str = "strict",
    pdf_text: bool = True,
    pre: Mapping[str, list[tuple[str, bytes]]] | None = None,
    term: str = "gitw",
    version_ctx: bool = False,
) -> list[Finding]:
    if ip == "strict":
        def find_ips(v: bytes) -> Iterator[str]:
            return strict_ips(v, version_ctx)
    else:
        find_ips = broad_ips
    terms = [(t, t.encode("utf-8")) for t in deny]
    out: list[Finding] = []
    for p in changed:
        data = files.get(p, b"")
        seen_ip = False
        seen_terms: set[str] = set()
        if pre is not None:
            vs = pre[p]
        else:
            vs = views(data, p, pdf_text=pdf_text) if decode else [(p, data)]
        for where, v in vs:
            low = v.lower() if term == "ci" and len(seen_terms) < len(terms) else None
            if not seen_ip:
                for hit in find_ips(v):
                    out.append(Finding("internal_address", p, f"{where} {hit}"))
                    seen_ip = True
                    break
            for t, tb in terms:
                hit = term_hit_ci(v, tb, low) if term == "ci" else git_word_hit(v, tb)
                if t not in seen_terms and hit:
                    out.append(Finding("denylisted_term", p, f"{where} {t}"))
                    seen_terms.add(t)
        # 파일당 사유별 한 건씩만 보고한다(같은 값이 여러 보기에 반복돼 나오므로)
    return out
