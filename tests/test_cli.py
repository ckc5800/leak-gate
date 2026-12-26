"""M5 명령줄: staged·range·claude-hook·install-hook·허용 목록·가린 출력. 임시 git 저장소와 가짜 값만 쓴다."""
from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest

from leakgate import cli
from leakgate.cli import _all_flag, allowed, claude_hook, main, parse_allow
from leakgate.gate import GATE

FAKE_IP = "10.99.1.22"
TERM = "ACMEINS"


def g(repo: Path, *args: str) -> str:
    return subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false",
                           "-c", "core.autocrlf=false", *args], cwd=repo, check=True, capture_output=True, text=True).stdout


def write(repo: Path, rel: str, text: str) -> None:
    p = repo / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text, encoding="utf-8", newline="\n")


@pytest.fixture
def repo(tmp_path, monkeypatch):
    r = tmp_path / "r"
    r.mkdir()
    g(r, "init", "-q")
    write(r, "README.md", "# 프로젝트\n")
    g(r, "add", "-A")
    g(r, "commit", "-qm", "init")
    monkeypatch.chdir(r)
    monkeypatch.setenv("LEAKGATE_DENYLIST", TERM + "\n")
    return r


def test_staged_checks_index_not_worktree(repo, capsys):
    write(repo, "config/app.yaml", f"host: {FAKE_IP}\n")
    g(repo, "add", "config/app.yaml")
    write(repo, "config/app.yaml", "host: localhost\n")  # 작업 폴더에서 고쳐도 인덱스는 그대로
    assert main(["staged"]) == 1
    assert "internal_address  config/app.yaml" in capsys.readouterr().err
    g(repo, "add", "config/app.yaml")
    assert main(["staged"]) == 0


def test_staged_all_flag_sees_unstaged_tracked_change(repo):
    write(repo, "README.md", f"# 프로젝트\n{TERM} 상담센터\n")
    assert main(["staged"]) == 0
    assert main(["staged", "-a"]) == 1


def test_never_prints_term_and_mask_hides_values(repo, capsys):
    write(repo, f"docs/{TERM}_notes.md", f"{TERM} 회의록\n")
    write(repo, "config/app.yaml", f"host: {FAKE_IP}\n")
    g(repo, "add", "-A")
    assert main(["staged"]) == 1
    err = capsys.readouterr().err
    assert "거부 목록 용어" in err and f"{TERM} 회의록" not in err and FAKE_IP in err  # 로컬은 IP 를 보여 준다
    assert main(["staged", "--mask"]) == 1
    err = capsys.readouterr().err
    assert TERM not in err and TERM.lower() not in err.lower() and FAKE_IP not in err and "10.x.x.x" in err
    g(repo, "commit", "-qm", "leak")
    assert main(["range", "HEAD~1..HEAD"]) == 1  # CI 는 기본으로 가린다
    out = capsys.readouterr().out
    assert TERM.lower() not in out.lower() and FAKE_IP not in out


def test_allow_value_needs_every_ip_to_match(repo):
    write(repo, ".leakgate-allow", "internal_address  config/*  10.99.1.*\n")
    write(repo, "config/app.yaml", f"host: {FAKE_IP}\n")
    g(repo, "add", "-A")
    assert main(["staged"]) == 0
    write(repo, "config/app.yaml", f"host: {FAKE_IP}\nbackup: 192.168.35.12\n")  # 첫 값만 맞고 둘째는 안 맞음
    g(repo, "add", "-A")
    assert main(["staged"]) == 1
    write(repo, "other/app.yaml", f"host: {FAKE_IP}\n")  # 경로가 안 맞음
    write(repo, "config/app.yaml", f"host: {FAKE_IP}\n")
    g(repo, "add", "-A")
    assert main(["staged"]) == 1


def test_allow_rejects_term_value_and_unknown_class():
    rules, warns = parse_allow(f"denylisted_term docs/* {TERM}\nwhatever x\ninternal_address tests/*\n")
    assert [r.cls for r in rules] == ["internal_address"] and len(warns) == 2


def test_range_uses_allowlist_from_base(repo):
    write(repo, ".leakgate-allow", "internal_address  config/*\n")
    write(repo, "config/app.yaml", f"host: {FAKE_IP}\n")
    g(repo, "add", "-A")
    g(repo, "commit", "-qm", "허용 목록과 값을 한 커밋에")
    assert main(["range", "HEAD~1..HEAD"]) == 1   # 시작 커밋에는 허용 목록이 없다
    write(repo, "config/app.yaml", f"host: {FAKE_IP}\nport: 8080\n")
    g(repo, "add", "-A")
    g(repo, "commit", "-qm", "다음 커밋")
    assert main(["range", "HEAD~1..HEAD"]) == 0   # 이제 시작 커밋의 허용 목록이 적용된다


def test_range_new_branch_zero_base_checks_tip(repo):
    write(repo, "config/app.yaml", f"host: {FAKE_IP}\n")
    g(repo, "add", "-A")
    g(repo, "commit", "-qm", "c")
    assert main(["range", "0" * 40 + "..HEAD"]) == 1


def hook(cmd: str, cwd: Path) -> tuple[int, str]:
    return claude_hook(json.dumps({"tool_name": "Bash", "tool_input": {"command": cmd}, "cwd": str(cwd)}), [TERM])


def test_claude_hook(repo):
    assert hook("ls -la", repo)[0] == 0
    assert claude_hook(json.dumps({"tool_name": "Write", "tool_input": {}}), [TERM])[0] == 0
    write(repo, "config/app.yaml", f"host: {FAKE_IP}\n")
    g(repo, "add", "-A")
    code, msg = hook('git add -A && git commit -m "설정 추가"', repo)
    assert code == 2 and "internal_address" in msg and FAKE_IP not in msg  # 에이전트 기록에는 가린 값
    assert hook('echo "git commit 은 여기서 안 함"', repo)[0] == 0
    g(repo, "commit", "-qm", "x")
    write(repo, "README.md", f"{TERM} 메모\n")                   # 스테이징 안 한 추적 파일 수정
    assert hook('git commit -m "fix -a typo"', repo)[0] == 0      # 메시지 안의 -a 는 옵션이 아님
    assert hook('git status; git commit -am "메모"', repo)[0] == 2
    assert hook(f'git -C "{repo}" commit --all -m x', repo.parent)[0] == 2


def test_all_flag():
    assert _all_flag(["-am", "x"]) and _all_flag(["--all"]) and _all_flag(["-m", "x", "-a"]) and _all_flag(["-va"])
    assert not _all_flag(["-m", "-a"]) and not _all_flag(["-ma"]) and not _all_flag(["--", "-a"])


def test_install_hook(repo):
    assert main(["install-hook"]) == 0
    hook_file = repo / ".git" / "hooks" / "pre-commit"
    text = hook_file.read_text(encoding="utf-8")
    assert "-m leakgate staged" in text and "${PYTHONPATH:+" + os.pathsep + "$PYTHONPATH}" in text  # 윈도는 ';'

    assert main(["install-hook"]) == 2   # 있으면 덮어쓰지 않음
    assert main(["install-hook", "--force"]) == 0


def test_install_hook_with_gitleaks(repo, tmp_path):
    hook_file = repo / ".git" / "hooks" / "pre-commit"
    assert main(["install-hook", "--gitleaks", str(tmp_path / "없음.exe")]) == 2 and not hook_file.exists()
    fake = tmp_path / "gitleaks.exe"
    fake.write_bytes(b"")
    assert main(["install-hook", "--gitleaks", str(fake)]) == 0
    text = hook_file.read_text(encoding="utf-8")
    # leak-gate 가 먼저 돌고 실패하면 그 코드로 끝난다. gitleaks 는 그 뒤에
    lg, gl = text.index("-m leakgate staged || exit $?"), text.index("git --pre-commit --staged")
    assert lg < gl and fake.resolve().as_posix() in text and "exit 2" in text


@pytest.mark.skipif(shutil.which("sh") is None, reason="sh 없음")
def test_gitleaks_hook_fails_closed_when_exe_missing(repo, tmp_path):
    fake = tmp_path / "gitleaks.exe"
    fake.write_bytes(b"")
    assert main(["install-hook", "--gitleaks", str(fake)]) == 0
    fake.unlink()
    p = subprocess.run(["sh", ".git/hooks/pre-commit"], cwd=repo, capture_output=True, text=True, encoding="utf-8")
    assert p.returncode == 2 and "gitleaks" in p.stderr


def test_error_blocks_instead_of_passing(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)          # git 저장소가 아님
    assert main(["staged"]) == 2


def test_own_allowlist_still_blocks_m0_cases():
    """leak-gate 자신의 허용 목록을 써도 M0 케이스는 막힌다(M5 기준).
    예외는 I1 하나: README 의 10.99.1.22 는 leak-gate README 가 실제로 쓰는 가짜 값과 같아 허용 목록이 의도대로 푼다.
    같은 자리에 허용 목록 밖 값을 두면 막힌다."""
    from bench.cases import DENY, build_cases
    rules, warns = parse_allow((Path(__file__).resolve().parents[1] / ".leakgate-allow").read_text(encoding="utf-8"))
    assert not warns and rules
    passed = []
    for c in build_cases():
        if c.label is None:
            continue
        files = dict(c.files)
        fs = [f for f in GATE(files, list(c.changed_paths()), DENY) if not allowed(f, rules, files)]
        if not fs:
            passed.append(c.id)
    assert passed == ["I1"]
    files = {"README.md": b"## \xec\x84\x9c\xeb\xb2\x84\nhost 10.99.2.7\n"}
    assert [f for f in GATE(files, ["README.md"], ()) if not allowed(f, rules, files)]


def test_folder_wide_allow_would_pass_incident_2():
    """폴더째 푸는 허용 목록은 사고 2(tests/fixtures 의 실제 이력서)를 통과시킨다. 그래서 파일 형식으로 좁혔다."""
    from bench.cases import DENY, build_cases
    d1 = next(c for c in build_cases() if c.id == "D1")
    files = dict(d1.files)
    fs = GATE(files, list(d1.changed_paths()), DENY)
    wide, _ = parse_allow("personal_document tests/*\n")
    narrow, _ = parse_allow("personal_document tests/test_*.py\n")
    assert fs and all(allowed(f, wide, files) for f in fs)
    assert not any(allowed(f, narrow, files) for f in fs)


def test_cli_module_has_no_terms():
    src = Path(cli.__file__).read_text(encoding="utf-8")
    assert TERM not in src
