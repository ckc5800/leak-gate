"""게이트 조립. 마일스톤마다 한 축만 바꾼다.

M1: 내용 검사는 현행 점검(current_practice) 그대로 두고 구조 규칙(경로·미참조 자산)만 더한다.
    참조 판정은 경로 풀이(resolve)를 채택, 이름 대조(basename)는 비교 기록용으로만 남긴다(README M1).
M2: 구조 규칙은 M1 그대로 두고 내용 검사를 바꾼다. 두 축을 따로 잰다.
    - 해제(decode): 원본 바이트만 볼지, 컨테이너·인코딩을 풀어 볼지
    - IP 패턴(ip): 현행 grep 패턴(broad)인지, 특정 호스트 사설 IP 만(strict)인지
"""
from __future__ import annotations

from typing import Mapping, Sequence

from .baselines import BASELINES, current_practice
from .case import Detector, Finding
from .rules import check_assets, check_content, check_paths


def m1(asset_mode: str) -> Detector:
    def detect(files: Mapping[str, bytes], changed: Sequence[str], deny: Sequence[str]) -> list[Finding]:
        return check_paths(changed) + check_assets(files, changed, asset_mode) + current_practice(files, changed, deny)
    detect.__name__ = f"m1_{asset_mode}"
    return detect


def m2(decode: bool, ip: str) -> Detector:
    def detect(files: Mapping[str, bytes], changed: Sequence[str], deny: Sequence[str]) -> list[Finding]:
        return (check_paths(changed) + check_assets(files, changed, "resolve")
                + check_content(files, changed, deny, decode=decode, ip=ip))
    detect.__name__ = f"m2_{'decode' if decode else 'plain'}_{ip}"
    return detect


DETECTORS: dict[str, Detector] = {
    **BASELINES,
    "m1_basename": m1("basename"),
    "m1_resolve": m1("resolve"),
    "m2_plain_broad": m2(False, "broad"),
    "m2_decode_broad": m2(True, "broad"),
    "m2_plain_strict": m2(False, "strict"),
    "m2_decode_strict": m2(True, "strict"),
}

GATE = DETECTORS["m2_decode_strict"]  # 현재 채택 구성(README M2)
