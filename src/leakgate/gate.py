"""게이트 조립. 마일스톤마다 한 축만 바꾼다.

M1: 내용 검사는 현행 점검(current_practice) 그대로 두고 구조 규칙(경로·미참조 자산)만 더한다.
    참조 판정은 경로 풀이(resolve)를 채택, 이름 대조(basename)는 비교 기록용으로만 남긴다(README M1).
"""
from __future__ import annotations

from typing import Mapping, Sequence

from .baselines import BASELINES, current_practice
from .case import Detector, Finding
from .rules import check_assets, check_paths


def m1(asset_mode: str) -> Detector:
    def detect(files: Mapping[str, bytes], changed: Sequence[str], deny: Sequence[str]) -> list[Finding]:
        return check_paths(changed) + check_assets(files, changed, asset_mode) + current_practice(files, changed, deny)
    detect.__name__ = f"m1_{asset_mode}"
    return detect


DETECTORS: dict[str, Detector] = {
    **BASELINES,
    "m1_basename": m1("basename"),
    "m1_resolve": m1("resolve"),
}

GATE = DETECTORS["m1_resolve"]  # 현재 채택 구성
