"""케이스·판정 결과의 공통 자료형.

게이트(탐지기)는 한 커밋을 입력으로 받는다. 커밋은 저장소 전체 파일(files)과
그중 이번에 추가·수정된 경로(changed)로 표현한다. 미참조 이미지처럼 저장소
문맥이 있어야 판단할 수 있는 사고가 있어서 변경분만 넘기지 않는다.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Callable, Mapping, Sequence

# 실제 사고 5종 (docs/incidents.md)
CLASSES = (
    "path_pollution",      # 사고 1: 펼쳐지지 않은 환경변수 폴더·OS 캐시가 커밋됨
    "personal_document",   # 사고 2: 실제 이력서·공문서가 테스트 픽스처로 커밋됨
    "unreferenced_asset",  # 사고 3: 어느 페이지도 쓰지 않는 사진이 정적 사이트로 공개됨
    "denylisted_term",     # 사고 4: 고객사명이 본문·파생 산출물에 남음
    "internal_address",    # 사고 5: 내부 IP·호스트가 문서·인덱스에 남음
)


@dataclass(frozen=True)
class Finding:
    cls: str | None  # None = 사유 없는 차단(전부 차단 대조군)
    path: str
    detail: str = ""


@dataclass(frozen=True)
class Case:
    id: str
    label: str | None  # None = 정상 커밋(차단하면 오탐)
    desc: str
    files: Mapping[str, bytes]
    changed: tuple[str, ...] = ()  # 비면 files 전체가 이번 커밋의 변경분
    tags: tuple[str, ...] = ()     # hard_negative 등 설계 의도 표시

    def changed_paths(self) -> tuple[str, ...]:
        return self.changed or tuple(self.files)


# detect(files, changed, deny) -> findings
Detector = Callable[[Mapping[str, bytes], Sequence[str], Sequence[str]], list[Finding]]
