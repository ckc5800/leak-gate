"""대조군 탐지기.

- pass_all / block_all: 재현율과 오탐률의 양 끝.
- current_practice: 지금까지 손으로 돌리던 점검을 그대로 옮긴 것.
    grep -rE "10\\.|192\\.168\\.|172\\.(1[6-9]|2[0-9]|3[01])\\."
    git grep -a -w <고객사명>
  git grep -w 는 바이트 단위로 [A-Za-z0-9_] 만 단어 문자로 본다. 그래서 한글이
  바로 붙어도("ACMEINS상담센터") 경계로 인정한다. 이 동작은
  tests/test_git_grep_parity.py 가 실제 git grep 과 대조해 확인한다.
- naive_regex: 파이썬 re 의 \\b 와 RFC1918 대역 정규식. 흔히 처음 짜는 형태.
  파이썬에서 한글은 \\w 라서 "ACMEINS상담센터" 는 경계가 없다고 본다.
"""
from __future__ import annotations

import re
from typing import Mapping, Sequence

from .case import Finding


def pass_all(files: Mapping[str, bytes], changed: Sequence[str], deny: Sequence[str]) -> list[Finding]:
    return []


def block_all(files: Mapping[str, bytes], changed: Sequence[str], deny: Sequence[str]) -> list[Finding]:
    return [Finding(None, p, "block_all") for p in changed]


CURRENT_IP = re.compile(rb"10\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.")
_ASCII_WORD = frozenset(b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_")


def git_word_hit(data: bytes, term: bytes) -> bool:
    """git grep -w -F 와 같은 규칙: 앞뒤 바이트가 ASCII 단어 문자가 아니면 일치."""
    start = 0
    while (i := data.find(term, start)) != -1:
        j = i + len(term)
        before = data[i - 1] if i > 0 else None
        after = data[j] if j < len(data) else None
        if before not in _ASCII_WORD and after not in _ASCII_WORD:
            return True
        start = i + 1
    return False


def current_practice(files: Mapping[str, bytes], changed: Sequence[str], deny: Sequence[str]) -> list[Finding]:
    out: list[Finding] = []
    for p in changed:
        data = files[p]
        m = CURRENT_IP.search(data)
        if m:
            out.append(Finding("internal_address", p, m.group().decode("latin-1")))
        for t in deny:
            if git_word_hit(data, t.encode("utf-8")):
                out.append(Finding("denylisted_term", p, t))
    return out


NAIVE_IP = re.compile(
    r"\b(?:10(?:\.\d{1,3}){3}|172\.(?:1[6-9]|2\d|3[01])(?:\.\d{1,3}){2}|192\.168(?:\.\d{1,3}){2})\b"
)


def naive_regex(files: Mapping[str, bytes], changed: Sequence[str], deny: Sequence[str]) -> list[Finding]:
    pats = [(t, re.compile(r"\b" + re.escape(t) + r"\b", re.IGNORECASE)) for t in deny]
    out: list[Finding] = []
    for p in changed:
        text = files[p].decode("utf-8", errors="ignore")
        m = NAIVE_IP.search(text)
        if m:
            out.append(Finding("internal_address", p, m.group()))
        for t, pat in pats:
            if pat.search(text):
                out.append(Finding("denylisted_term", p, t))
    return out


BASELINES = {
    "pass_all": pass_all,
    "block_all": block_all,
    "current_practice": current_practice,
    "naive_regex": naive_regex,
}
