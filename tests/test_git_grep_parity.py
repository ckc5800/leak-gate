"""current_practice 대조군이 실제 git grep 과 같은 판정을 내리는지 확인한다.
대조군을 잘못 재현하면 '현행 점검보다 낫다'는 결론이 거짓이 된다."""
from __future__ import annotations

import shutil
import subprocess

import pytest

from bench.cases import DENY, build_cases
from leakgate.baselines import current_practice

pytestmark = pytest.mark.skipif(shutil.which("git") is None, reason="git 없음")


def _git(cwd, *args):
    r = subprocess.run(["git", "-c", "core.autocrlf=false", "-c", "core.quotepath=off", *args],
                       cwd=cwd, capture_output=True)
    assert r.returncode in (0, 1), r.stderr.decode("utf-8", "ignore")
    return r.stdout.decode("utf-8").split()


def test_current_practice_matches_real_git_grep(tmp_path):
    cases = build_cases()
    owner = {}
    for c in cases:
        for i, p in enumerate(c.changed_paths()):
            name = f"{c.id}/f{i}.bin"
            (tmp_path / c.id).mkdir(exist_ok=True)
            (tmp_path / name).write_bytes(c.files[p])
            owner[name] = c.id
    (tmp_path / "pats.txt").write_bytes("\n".join(DENY).encode("utf-8") + b"\n")
    _git(tmp_path, "init", "-q")
    _git(tmp_path, "add", "-A")

    git_term = {owner[f] for f in _git(tmp_path, "grep", "-a", "-l", "-w", "-F", "-f", "pats.txt") if f in owner}
    git_ip = {owner[f] for f in _git(tmp_path, "grep", "-a", "-l", "-E",
                                     r"10\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.") if f in owner}

    emu_term, emu_ip = set(), set()
    for c in cases:
        for f in current_practice(c.files, c.changed_paths(), DENY):
            (emu_term if f.cls == "denylisted_term" else emu_ip).add(c.id)

    assert emu_term and emu_ip  # 둘 다 비어서 통과하는 일을 막음
    assert emu_term == git_term
    assert emu_ip == git_ip
