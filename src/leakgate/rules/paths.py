"""사고 1: 경로 오염.

내용이 아니라 경로만 본다. 두 가지를 잡는다.
- 펼쳐지지 않은 환경변수가 폴더 이름으로 남은 것: %SystemDrive%, ${HOME}, 리터럴 ~ 폴더
- OS·오피스가 만드는 부산물: Thumbs.db, desktop.ini, .DS_Store, ~$ 잠금 파일 등
"""
from __future__ import annotations

import re
from typing import Iterable

from ..case import Finding

_ENV = re.compile(r"%[A-Za-z_][A-Za-z0-9_()]*%|\$\{[A-Za-z_][A-Za-z0-9_]*\}|^\$[A-Za-z_][A-Za-z0-9_]*$|^\$env:", re.I)
_JUNK_NAMES = {"thumbs.db", "ehthumbs.db", "desktop.ini", ".ds_store"}
_JUNK_PREFIX = ("~$", "._", ".~lock.")


def check_paths(changed: Iterable[str]) -> list[Finding]:
    out: list[Finding] = []
    for p in changed:
        segs = p.split("/")
        for seg in segs[:-1]:
            m = _ENV.search(seg)
            if m:
                out.append(Finding("path_pollution", p, f"펼쳐지지 않은 변수 {m.group()}"))
                break
            if seg == "~":
                out.append(Finding("path_pollution", p, "리터럴 ~ 폴더"))
                break
        name = segs[-1].lower()
        if name in _JUNK_NAMES or name.startswith(_JUNK_PREFIX):
            out.append(Finding("path_pollution", p, f"OS·오피스 부산물 {segs[-1]}"))
    return out
