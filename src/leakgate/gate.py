"""게이트 조립. 마일스톤마다 한 축만 바꾼다.

M1: 내용 검사는 현행 점검(current_practice) 그대로 두고 구조 규칙(경로·미참조 자산)만 더한다.
    참조 판정은 경로 풀이(resolve)를 채택, 이름 대조(basename)는 비교 기록용으로만 남긴다(README M1).
M2: 구조 규칙은 M1 그대로 두고 내용 검사를 바꾼다. 두 축을 따로 잰다.
    - 해제(decode): 원본 바이트만 볼지, 컨테이너·인코딩을 풀어 볼지
    - IP 패턴(ip): 현행 grep 패턴(broad)인지, 특정 호스트 사설 IP 만(strict)인지
M3: M2 채택 구성에 PDF 본문 복원(ToUnicode)과 개인 문서 규칙을 더한다.
    주민번호 체크섬 확인을 켤지(checksum) 끌지(nocheck), 아무 2종이면 막을지(any2)
    2종 중 하나가 휴대폰·주민번호여야 막을지(strong)를 비교한다.
M3.1: 홀드아웃 v1 에서 드러난 빈틈 보완(README 보완 계획 9개 항목). M3 채택 구성에 모두 켠다.
    효과는 보완 전에 등록한 홀드아웃 v2 로 잰다.
M4.1: 실제 이력(M4) 오탐 두 원인 보완. 한글 경계(left·both) x 원본 바이트(ctx·cs) 2x2, 나머지는 M3.1 그대로.
"""
from __future__ import annotations

from typing import Mapping, Sequence

from .baselines import BASELINES, current_practice
from .case import Detector, Finding
from .rules import check_assets, check_content, check_paths, check_personal
from .rules.decode import decode_all


def m1(asset_mode: str) -> Detector:
    def detect(files: Mapping[str, bytes], changed: Sequence[str], deny: Sequence[str]) -> list[Finding]:
        return check_paths(changed) + check_assets(files, changed, asset_mode) + current_practice(files, changed, deny)
    detect.__name__ = f"m1_{asset_mode}"
    return detect


def m2(decode: bool, ip: str) -> Detector:
    def detect(files: Mapping[str, bytes], changed: Sequence[str], deny: Sequence[str]) -> list[Finding]:
        return (check_paths(changed) + check_assets(files, changed, "resolve")
                + check_content(files, changed, deny, decode=decode, ip=ip, pdf_text=False))
    detect.__name__ = f"m2_{'decode' if decode else 'plain'}_{ip}"
    return detect


def m3(rrn_checksum: bool, require_strong: bool = True) -> Detector:
    def detect(files: Mapping[str, bytes], changed: Sequence[str], deny: Sequence[str]) -> list[Finding]:
        pre = decode_all(files, changed, pdf_text=True)  # 한 번 풀어 두 내용 규칙이 나눠 쓴다
        return (check_paths(changed) + check_assets(files, changed, "resolve")
                + check_content(files, changed, deny, ip="strict", pre=pre)
                + check_personal(files, changed, rrn_checksum=rrn_checksum, require_strong=require_strong, pre=pre))
    detect.__name__ = f"m3_{'checksum' if rrn_checksum else 'nocheck'}_{'strong' if require_strong else 'any2'}"
    return detect


def m31() -> Detector:
    def detect(files: Mapping[str, bytes], changed: Sequence[str], deny: Sequence[str]) -> list[Finding]:
        pre = decode_all(files, changed, pdf_text=True, normalize=True)
        return (check_paths(changed, backslash=True) + check_assets(files, changed, "resolve", strip_comments=True)
                + check_content(files, changed, deny, ip="strict", pre=pre, term="ci", version_ctx=True)
                + check_personal(files, changed, pre=pre, phone_intl=True))
    detect.__name__ = "m31"
    return detect


def m41(hangul: str, raw: str) -> Detector:
    def detect(files: Mapping[str, bytes], changed: Sequence[str], deny: Sequence[str]) -> list[Finding]:
        pre = decode_all(files, changed, pdf_text=True, normalize=True)
        return (check_paths(changed, backslash=True) + check_assets(files, changed, "resolve", strip_comments=True)
                + check_content(files, changed, deny, ip="strict", pre=pre, term="m41", version_ctx=True,
                                hangul=hangul, raw=raw)
                + check_personal(files, changed, pre=pre, phone_intl=True))
    detect.__name__ = f"m41_{hangul}_{raw}"
    return detect


M71_FLAGS = ("paths", "hangul_ascii", "views", "personal_text", "binary_norm")


def m71(off: Sequence[str] = ()) -> Detector:
    """M4.1 채택 게이트 + M7.1 보완. off 에 넣은 보완은 끈다(하나씩 효과를 보려고).

    paths: 경로에도 용어·IP / hangul_ascii: 한글 용어 쪽 ASCII 경계 완화 /
    views: pickle·SQLite 보기 / binary_norm: 이진 원본에 정규화 보기 안 만듦 / personal_text: 개인 문서는 텍스트 보기만"""
    on = {f: f not in off for f in M71_FLAGS}

    def detect(files: Mapping[str, bytes], changed: Sequence[str], deny: Sequence[str]) -> list[Finding]:
        pre = decode_all(files, changed, pdf_text=True, normalize=True, m71=on["views"], skip_bn=on["binary_norm"])
        return (check_paths(changed, backslash=True) + check_assets(files, changed, "resolve", strip_comments=True)
                + check_content(files, changed, deny, ip="strict", pre=pre, term="m41", version_ctx=True,
                                hangul="left", raw="ctx", hangul_ascii=not on["hangul_ascii"], paths=on["paths"])
                + check_personal(files, changed, pre=pre, phone_intl=True, text_only=on["personal_text"]))
    detect.__name__ = "m71" + ("_off_" + "_".join(off) if off else "")
    return detect


DETECTORS: dict[str, Detector] = {
    **BASELINES,
    "m1_basename": m1("basename"),
    "m1_resolve": m1("resolve"),
    "m2_plain_broad": m2(False, "broad"),
    "m2_decode_broad": m2(True, "broad"),
    "m2_plain_strict": m2(False, "strict"),
    "m2_decode_strict": m2(True, "strict"),
    "m3_nocheck_any2": m3(False, False),
    "m3_nocheck_strong": m3(False, True),
    "m3_checksum_any2": m3(True, False),
    "m3_checksum_strong": m3(True, True),
    "m31": m31(),
    **{f"m41_{h}_{r}": m41(h, r) for h in ("left", "both") for r in ("ctx", "cs")},
    "m71": m71(),
    **{f"m71_off_{f}": m71((f,)) for f in M71_FLAGS},
}

GATE = DETECTORS["m71"]  # 현재 채택 구성(README M7.1, 그 전 M4.1 m41_left_ctx)
