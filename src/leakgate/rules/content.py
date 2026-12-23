"""내용 규칙: 거부 목록 용어와 내부 주소.

두 축을 따로 바꿀 수 있게 나눴다(README M2).
- decode: 원본 바이트만 볼지, decode.views() 로 컨테이너·인코딩을 풀어 볼지
- ip: "broad" 는 현행 점검의 grep 패턴 그대로, "strict" 는 특정 호스트를 가리키는 사설 IPv4 만

용어 일치 규칙은 현행 점검과 같은 git grep -w 방식(ASCII 단어 문자 경계)을 쓴다.
한글이 바로 붙어도("ACMEINS상담센터") 잡기 위해서다(M0).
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

# 문서에 흔히 나오는 일반 주소. 특정 사내 호스트가 아니다.
GENERIC = frozenset({
    "172.17.0.1",  # 도커 기본 브리지(docker0) 게이트웨이
})


def _private(o: tuple[int, int, int, int]) -> bool:
    a, b = o[0], o[1]
    return a == 10 or (a == 172 and 16 <= b <= 31) or (a == 192 and b == 168)


def strict_ips(data: bytes) -> Iterator[str]:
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
) -> list[Finding]:
    find_ips = strict_ips if ip == "strict" else broad_ips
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
            if not seen_ip:
                for hit in find_ips(v):
                    out.append(Finding("internal_address", p, f"{where} {hit}"))
                    seen_ip = True
                    break
            for t, tb in terms:
                if t not in seen_terms and git_word_hit(v, tb):
                    out.append(Finding("denylisted_term", p, f"{where} {t}"))
                    seen_terms.add(t)
        # 파일당 사유별 한 건씩만 보고한다(같은 값이 여러 보기에 반복돼 나오므로)
    return out
