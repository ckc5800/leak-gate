"""M6: gitleaks 와 비교.

  python -m bench.m6 cases [--out results/m6_cases.json]
  python -m bench.m6 history <저장소[@N][=이름]>... [--deny 파일] [--out results/m6_history.json]

gitleaks 실행 파일은 환경변수 GITLEAKS(기본 D:/tools/gitleaks/gitleaks.exe)에서 찾는다. 저장소에 넣지 않는다.
- G0 기본: gitleaks 기본 설정 그대로
- G1 조정: 기본 규칙 + 거부 목록 용어 규칙 + 사설 IPv4 규칙 + 압축 해제 깊이 3
거부 목록이 든 설정 파일은 임시 폴더에만 쓰고 지운다. 결과 파일에는 개수만 남긴다(경로·용어는 화면에만).
"""
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from collections import Counter, defaultdict
from pathlib import Path
from time import perf_counter
from typing import Mapping, Sequence

from leakgate.case import CLASSES, Finding
from leakgate.cli import load_deny
from leakgate.gate import GATE
from leakgate.gitio import Blobs, commit_input, git

GITLEAKS = os.environ.get("GITLEAKS", "D:/tools/gitleaks/gitleaks.exe")
PRIVATE_IP = r"\b(?:10\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])|192\.168)\.\d{1,3}\.\d{1,3}\b"
RULE_CLS = {"lg-denylist": "denylisted_term", "lg-private-ip": "internal_address"}


def config_toml(deny: Sequence[str]) -> str:
    rules = ['[extend]\nuseDefault = true\n',
             f"[[rules]]\nid = \"lg-private-ip\"\ndescription = \"private IPv4\"\nregex = '''{PRIVATE_IP}'''\n"]
    if deny:
        alt = "|".join(re.escape(t) for t in deny)
        rules.append(f"[[rules]]\nid = \"lg-denylist\"\ndescription = \"denylist\"\nregex = '''(?i)(?:{alt})'''\n")
    return "\n".join(rules)


class Gitleaks:
    def __init__(self, mode: str, deny: Sequence[str]):
        self.mode = mode
        self.tmp = Path(tempfile.mkdtemp(prefix="lg_m6_"))
        self.cfg = None
        if mode == "G1":
            self.cfg = self.tmp / "gitleaks.toml"
            self.cfg.write_text(config_toml(deny), encoding="utf-8")

    def args(self) -> list[str]:
        a = ["--no-banner", "--exit-code", "0", "--redact", "-l", "error", "-f", "json"]
        if self.mode == "G1":
            a += ["-c", str(self.cfg), "--max-archive-depth", "3"]
        return a

    def run(self, sub: list[str], report: Path) -> list[dict]:
        env = {k: v for k, v in os.environ.items() if not k.startswith("GITLEAKS")}
        p = subprocess.run([GITLEAKS, *sub, *self.args(), "-r", str(report)], capture_output=True, text=True,
                           encoding="utf-8", errors="replace", env=env)
        if p.returncode != 0:
            raise RuntimeError(f"gitleaks 실패({p.returncode}): {p.stderr[-300:]}")
        text = report.read_text(encoding="utf-8") if report.exists() else "[]"
        return json.loads(text or "[]")

    def close(self) -> None:
        shutil.rmtree(self.tmp, ignore_errors=True)


def detector(gl: Gitleaks):
    """케이스 입력(files, changed)을 임시 폴더에 써서 gitleaks dir 로 검사하는 탐지기."""
    def detect(files: Mapping[str, bytes], changed: Sequence[str], deny: Sequence[str]) -> list[Finding]:
        root = Path(tempfile.mkdtemp(prefix="case_", dir=gl.tmp))
        written = {}
        for p in changed:
            try:
                fp = root / p
                fp.parent.mkdir(parents=True, exist_ok=True)
                fp.write_bytes(files.get(p, b""))
                written[fp.resolve().as_posix().lower()] = p
            except (OSError, ValueError):
                continue  # 윈도에서 만들 수 없는 경로는 gitleaks 도 볼 수 없다
        out = []
        for f in gl.run(["dir", str(root)], root / "report.json"):
            fpath = f.get("File", "").split("!", 1)[0]
            key = Path(fpath).resolve().as_posix().lower() if fpath else ""
            p = written.get(key)
            if p is None:
                for k, v in written.items():
                    if key.startswith(k):
                        p = v
            if p is not None:
                out.append(Finding(RULE_CLS.get(f.get("RuleID"), "secret"), p, f.get("RuleID", "")))
        shutil.rmtree(root, ignore_errors=True)
        return out
    detect.__name__ = f"gitleaks_{gl.mode}"
    return detect


def cmd_cases(out_path: str) -> int:
    from bench.cases import DENY as D0, build_cases
    from bench.holdout import DENY as D1, build_holdout
    from bench.holdout_v2 import DENY as D2, build_holdout_v2
    from bench.score import run, summarize
    sets = {"m0": (build_cases(), D0), "v1": (build_holdout(), D1), "v2": (build_holdout_v2(), D2)}
    res: dict = {}
    for name, (cases, deny) in sets.items():
        res[name] = {}
        gls = {m: Gitleaks(m, deny) for m in ("G0", "G1")}
        try:
            dets = {"leak-gate": GATE, **{f"gitleaks {m}": detector(g) for m, g in gls.items()}}
            for k, d in dets.items():
                s = summarize(run(cases, d, deny))
                res[name][k] = {"caught": s["caught"], "positives": s["positives"], "fp": s["clean"]["flagged"],
                                "clean": s["clean"]["n"],
                                "per_class": {c: [s["per_class"][c]["caught"], s["per_class"][c]["n"]] for c in CLASSES}}
        finally:
            for g in gls.values():
                g.close()
    for name, r in res.items():
        print(f"\n{name}\n| 탐지기 | 재현율 | 오탐 | " + " | ".join(CLASSES) + " |")
        for k, s in r.items():
            print(f"| {k} | {s['caught']}/{s['positives']} | {s['fp']}/{s['clean']} | "
                  + " | ".join(f"{a}/{b}" for a, b in s["per_class"].values()) + " |")
    Path(out_path).write_text(json.dumps(res, ensure_ascii=False, indent=1), encoding="utf-8")
    return 0


def parse_spec(spec: str) -> tuple[Path, int | None, str]:
    name = None
    if "=" in spec:
        spec, name = spec.rsplit("=", 1)
    n = None
    if "@" in spec:
        spec, k = spec.rsplit("@", 1)
        n = int(k)
    return Path(spec), n, name or Path(spec).name


def cmd_history(specs: list[str], deny_path: str | None, out_path: str) -> int:
    deny = load_deny(deny_path)
    out = {"deny_terms": len(deny), "repos": {}}
    tot = Counter()
    for spec in specs:
        repo, n, name = parse_spec(spec)
        revs = git(repo, "rev-list", "--reverse", "--first-parent", "HEAD").decode().split()
        if n is not None:
            revs = revs[:n]
        tip = revs[-1]
        # leak-gate: 커밋별 판정과 (경로, 사유)
        blobs = Blobs(repo)
        lg_commits, lg_files = set(), set()
        t0 = perf_counter()
        for rev in revs:
            files, ch, _ = commit_input(repo, rev, blobs)
            fs = GATE(files, ch, deny) if ch else []
            if fs:
                lg_commits.add(rev)
                lg_files |= {(f.path, f.cls) for f in fs}
        lg_s = perf_counter() - t0
        blobs.close()
        row = {"commits": len(revs), "leakgate": {"commits": len(lg_commits), "files": len(lg_files), "s": round(lg_s, 1)}}
        for m in ("G0", "G1"):
            gl = Gitleaks(m, deny)
            try:
                t0 = perf_counter()
                found = gl.run(["git", str(repo), "--log-opts", f"--first-parent {tip}"], gl.tmp / "report.json")
                s = perf_counter() - t0
            finally:
                gl.close()
            g_commits = {f["Commit"] for f in found}
            g_files = {(f["File"].split("!", 1)[0], RULE_CLS.get(f["RuleID"], "secret")) for f in found}
            only = defaultdict(set)
            for f in found:
                if f["Commit"] not in lg_commits:
                    only[f["RuleID"]].add((f["Commit"][:7], f["File"]))
            row[m] = {"commits": len(g_commits), "both_commits": len(g_commits & lg_commits),
                      "files": len(g_files), "by_rule": dict(Counter(f["RuleID"] for f in found)), "s": round(s, 1),
                      "only_gitleaks_commits": len(g_commits - lg_commits)}
            g_paths = {gp for gp, _ in g_files}
            # 파일 단위: leak-gate 가 찾은 (경로, 사유) 중 gitleaks 가 같은 경로에서 무엇이든 찾은 것(gitleaks 에 유리하게 셈)
            row[m]["lg_files_covered_by_class"] = {c: [sum(1 for p, cc in lg_files if cc == c and p in g_paths),
                                                       sum(1 for _, cc in lg_files if cc == c)]
                                                   for c in sorted({cc for _, cc in lg_files})}
            for rule, items in sorted(only.items()):
                for c, fpath in sorted(items)[:20]:
                    print(f"[{name} {m}] gitleaks 만: {rule} {c} {fpath}")
        out["repos"][name] = row
        print(name, row, flush=True)
    Path(out_path).write_text(json.dumps(out, ensure_ascii=False, indent=1), encoding="utf-8")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("cases")
    c.add_argument("--out", default="results/m6_cases.json")
    h = sub.add_parser("history")
    h.add_argument("repos", nargs="+")
    h.add_argument("--deny")
    h.add_argument("--out", default="results/m6_history.json")
    a = ap.parse_args()
    if a.cmd == "cases":
        return cmd_cases(a.out)
    return cmd_history(a.repos, a.deny, a.out)


if __name__ == "__main__":
    sys.exit(main())
