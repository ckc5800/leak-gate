"""실제 저장소 HEAD 전수 점검: python -m bench.real_head <저장소 경로>...

추적 중인 모든 파일을 '이번에 들어온 파일'로 보고 구조 규칙을 돌린다. 지금 저장소는
정리가 끝난 상태라 걸리는 것은 대부분 오탐 후보이고, 하나씩 눈으로 판정한다.
걸린 경로는 화면에만 출력하고 파일에는 개수만 남긴다(경로 이름 자체가 민감할 수 있음).
"""
from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path
from time import perf_counter

from leakgate.rules import check_assets, check_content, check_paths, check_personal
from leakgate.rules.assets import ASSET_EXT, TEXT_EXT, is_site


def tracked(repo: Path) -> list[str]:
    r = subprocess.run(["git", "-c", "core.quotepath=off", "ls-files", "-z"], cwd=repo, capture_output=True, check=True)
    return [p for p in r.stdout.decode("utf-8").split("\0") if p]


def load(repo: Path, paths: list[str]) -> dict[str, bytes]:
    files: dict[str, bytes] = {}
    for p in paths:
        low = p.lower()
        if low.endswith(TEXT_EXT) or p in ("_config.yml", ".nojekyll"):
            fp = repo / p
            files[p] = fp.read_bytes() if fp.exists() else b""
        else:
            files[p] = b""  # 자산은 존재만 알면 된다
    return files


CONTENT_MODES = [(False, "broad"), (True, "broad"), (False, "strict"), (True, "strict")]


def _mask(detail: str) -> str:
    """'위치 a.b.c.d' 에서 IP 뒤 두 옥텟을 가린다(화면 출력용)."""
    where, _, ip = detail.rpartition(" ")
    parts = ip.split(".")
    return f"{where} {'.'.join(parts[:2] + ['x'] * (len(parts) - 2))}" if len(parts) == 4 else detail


def content_scan(repo: Path, paths: list[str]) -> dict:
    """추적 파일 전체를 원본 바이트로 읽어 내용 규칙 네 조합을 돌린다. 거부 목록은 비워 둔다
    (실제 고객사명은 M4 에서 저장소 밖 목록으로). 그래서 여기서 재는 것은 IP 축과 해제 비용이다."""
    files = {p: (repo / p).read_bytes() for p in paths if (repo / p).is_file()}
    row = {"bytes": sum(map(len, files.values()))}
    for decode, ip in CONTENT_MODES:
        key = f"{'decode' if decode else 'plain'}_{ip}"
        t0 = perf_counter()
        fs = check_content(files, list(files), (), decode=decode, ip=ip, pdf_text=False)
        row[key] = {"flagged_files": len({f.path for f in fs}), "ms": round((perf_counter() - t0) * 1000, 1)}
        if ip == "strict":
            for f in fs:
                print(f"[{repo.name}] 주소({key}) {_mask(f.detail)}")
    # M3: PDF 본문 복원을 켠 채택 구성의 비용, 개인 문서 규칙(값은 출력하지 않고 종류만)
    t0 = perf_counter()
    fs = check_content(files, list(files), (), decode=True, ip="strict", pdf_text=True)
    row["decode_strict_pdftext"] = {"flagged_files": len({f.path for f in fs}), "ms": round((perf_counter() - t0) * 1000, 1)}
    # 채택 게이트 전체(구조 규칙 + 내용 + 개인 문서)를 추적 파일 전부에 돌린 시간
    from leakgate.gate import GATE
    t0 = perf_counter()
    fs = GATE(files, list(files), ())
    row["gate"] = {"flagged_files": len({f.path for f in fs}), "ms": round((perf_counter() - t0) * 1000, 1)}
    # M3.1 후보(홀드아웃 v1 보완)를 같은 파일에 돌려 새 오탐과 비용을 본다
    from leakgate.gate import DETECTORS
    t0 = perf_counter()
    fs = DETECTORS["m31"](files, list(files), ())
    row["gate_m31"] = {"flagged_files": len({f.path for f in fs}), "ms": round((perf_counter() - t0) * 1000, 1),
                       "by_class": {c: len({f.path for f in fs if f.cls == c}) for c in sorted({f.cls for f in fs})}}
    for f in fs:
        shown = _mask(f.detail) if f.cls == "internal_address" else (f.detail if f.cls != "denylisted_term" else "")
        print(f"[{repo.name}] m31 {f.cls} {f.path} {shown}")
    for chk in (False, True):
        key = "personal_checksum" if chk else "personal_nocheck"
        t0 = perf_counter()
        fs = check_personal(files, list(files), rrn_checksum=chk)
        row[key] = {"flagged_files": len(fs), "ms": round((perf_counter() - t0) * 1000, 1)}
        for f in fs:
            print(f"[{repo.name}] 개인문서({key}) {f.path} [{f.detail}]")
    return row


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("repos", nargs="+")
    ap.add_argument("--out", default="results/m31_real_head.json")
    ap.add_argument("--content", action="store_true", help="내용 규칙(M2)도 돌린다")
    args = ap.parse_args()

    summary = {}
    for r in args.repos:
        repo = Path(r)
        paths = tracked(repo)
        files = load(repo, paths)
        row = {"tracked": len(paths), "path_pollution": len(check_paths(paths)), "site": is_site(files)}
        for f in check_paths(paths):
            print(f"[{repo.name}] 경로 {f.path}  ({f.detail})")
        if row["site"]:
            assets = [p for p in paths if p.lower().endswith(ASSET_EXT)]
            row["assets"] = len(assets)
            for mode in ("basename", "resolve"):
                fs = check_assets(files, assets, mode)
                row[f"unreferenced_{mode}"] = len(fs)
                for f in fs:
                    print(f"[{repo.name}] 미참조({mode}) {f.path}")
        if args.content:
            row["content"] = content_scan(repo, paths)
        summary[repo.name] = row
    print(json.dumps(summary, ensure_ascii=False, indent=1))
    Path(args.out).write_text(json.dumps(summary, ensure_ascii=False, indent=1), encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
