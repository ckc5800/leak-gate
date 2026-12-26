"""leak-gate 명령줄(M5). 종료 코드: 0 통과, 1 막음, 2 사용법·실행 오류.

  python -m leakgate staged [-a] [--show|--mask]      pre-commit 훅: 인덱스(다음 커밋 내용)를 검사
  python -m leakgate range <이전>..<이후> [--show]     CI: 범위의 커밋을 하나씩 검사(기본은 값을 가림)
  python -m leakgate claude-hook                       Claude Code PreToolUse 훅(표준 입력 JSON)
  python -m leakgate install-hook [저장소] [--force] [--gitleaks 실행파일]   .git/hooks/pre-commit 설치
                                                     (--gitleaks: leak-gate 통과 뒤 gitleaks 기본 규칙도 돌림, M6.1)

거부 목록: 환경변수 LEAKGATE_DENYLIST(내용, 줄마다 용어) > --deny 파일 > %USERPROFILE%/.leak-gate/denylist.txt
허용 목록: 저장소 루트의 .leakgate-allow (staged 는 인덱스의 것, range 는 범위 시작 커밋의 것)
"""
from __future__ import annotations

import argparse
import fnmatch
import json
import os
import re
import shlex
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable, Sequence

from .case import Finding
from .gate import GATE
from .gitio import Blobs, commit_input, git, read_at, repo_root, staged_input

ALLOW_FILE = ".leakgate-allow"
DEFAULT_DENY = Path(os.path.expanduser("~")) / ".leak-gate" / "denylist.txt"
_IP = re.compile(r"\b(\d{1,3})\.\d{1,3}\.\d{1,3}\.\d{1,3}\b")


# ---------- 거부 목록·허용 목록 ----------

def load_deny(path: str | None = None) -> list[str]:
    env = os.environ.get("LEAKGATE_DENYLIST")
    if env is not None:
        text = env
    else:
        p = Path(path) if path else DEFAULT_DENY
        text = p.read_text(encoding="utf-8") if p.exists() else ""
    return [ln.strip() for ln in text.splitlines() if ln.strip() and not ln.lstrip().startswith("#")]


@dataclass(frozen=True)
class AllowRule:
    cls: str
    path_glob: str
    value_glob: str | None


def parse_allow(text: str) -> tuple[list[AllowRule], list[str]]:
    """(규칙, 경고). 형식: '사유 경로글롭 [값글롭]'. 고객사명 사유는 값으로 풀 수 없다."""
    from .case import CLASSES
    rules, warns = [], []
    for n, ln in enumerate(text.splitlines(), 1):
        ln = ln.split("#", 1)[0].strip()
        if not ln:
            continue
        parts = ln.split()
        if len(parts) not in (2, 3) or parts[0] not in CLASSES:
            warns.append(f"{ALLOW_FILE}:{n}: 형식은 '사유 경로글롭 [값글롭]', 사유는 {', '.join(CLASSES)} 중 하나")
            continue
        if parts[0] == "denylisted_term" and len(parts) == 3:
            warns.append(f"{ALLOW_FILE}:{n}: 고객사명 사유는 값으로 풀 수 없음(경로로만)")
            continue
        rules.append(AllowRule(parts[0], parts[1], parts[2] if len(parts) == 3 else None))
    return rules, warns


def _value(f: Finding) -> str:
    return f.detail.rsplit(" ", 1)[-1] if f.cls == "internal_address" else ""


def _all_ips(data: bytes, path: str) -> set[str]:
    from .rules.content import strict_ips
    from .rules.decode import views
    return {ip for _, v in views(data, path, pdf_text=True, normalize=True) for ip in strict_ips(v, version_ctx=True)}


def allowed(f: Finding, rules: Sequence[AllowRule], files: dict[str, bytes] | None = None) -> bool:
    """값 글롭이 있는 규칙은 그 파일의 사설 IP 가 모두 글롭에 맞을 때만 푼다.
    게이트는 파일당 첫 IP 만 보고하므로, 첫 값만 보고 풀면 같은 파일의 다른 실제 IP 가 같이 통과한다."""
    for r in rules:
        if r.cls != f.cls or not fnmatch.fnmatchcase(f.path, r.path_glob):
            continue
        if r.value_glob is None:
            return True
        if f.cls == "internal_address":
            vals = _all_ips(files[f.path], f.path) if files is not None and f.path in files else {_value(f)}
            if vals and all(fnmatch.fnmatchcase(v, r.value_glob) for v in vals):
                return True
    return False


# ---------- 출력 ----------

def _mask_terms(s: str, deny: Sequence[str]) -> str:
    for t in sorted(deny, key=len, reverse=True):
        s = re.sub(re.escape(t), "***", s, flags=re.IGNORECASE)
    return s


def render(f: Finding, deny: Sequence[str], mask: bool) -> str:
    path, detail = f.path, f.detail
    if detail.startswith(path):
        detail = detail[len(path):].lstrip()  # 보기 위치가 경로로 시작하면 경로는 한 번만
    if f.cls == "denylisted_term":
        detail = "거부 목록 용어"  # 용어는 로컬에서도 찍지 않는다(화면 공유·로그로 목록이 새지 않게)
    elif mask:
        detail = _IP.sub(lambda m: m.group(1) + ".x.x.x", detail)
    if mask:
        path, detail = _mask_terms(path, deny), _mask_terms(detail, deny)
    return f"  {f.cls}  {path}  {detail}".rstrip()


def report(label: str, fs: Sequence[Finding], deny: Sequence[str], mask: bool, out=None) -> None:
    out = out or sys.stderr
    print(f"leak-gate: {label} 막음 {len(fs)}건", file=out)
    for f in sorted(fs, key=lambda f: (f.cls or "", f.path)):
        print(render(f, deny, mask), file=out)


# ---------- 검사 ----------

def check_staged(repo: Path, deny: Sequence[str], worktree: bool = False) -> tuple[list[Finding], list[str]]:
    blobs = Blobs(repo)
    try:
        files, ch = staged_input(repo, blobs, worktree=worktree)
        allow_raw = read_at(repo, None, ALLOW_FILE, blobs) or b""
    finally:
        blobs.close()
    rules, warns = parse_allow(allow_raw.decode("utf-8", "replace"))
    fs = [f for f in GATE(files, ch, deny) if not allowed(f, rules, files)]
    return fs, warns


def range_revs(repo: Path, spec: str) -> tuple[str | None, list[str]]:
    """'A..B' → (A, A 이후 B 까지의 커밋, 오래된 순). A 가 없거나 0으로만 된 값(새 브랜치 push)이면 B 하나만 본다."""
    if ".." not in spec:
        return None, [spec]
    a, b = spec.split("..", 1)
    if not a or set(a) == {"0"} or git(repo, "rev-parse", "-q", "--verify", a + "^{commit}", check=False) == b"":
        return None, [b]
    revs = git(repo, "rev-list", "--reverse", f"{a}..{b}").decode().split()
    return a, revs


def check_range(repo: Path, spec: str, deny: Sequence[str],
                use_allow: bool = True) -> tuple[dict[str, list[Finding]], list[str]]:
    base, revs = range_revs(repo, spec)
    blobs = Blobs(repo)
    try:
        allow_raw = (read_at(repo, base or revs[-1], ALLOW_FILE, blobs) or b"") if use_allow else b""
        rules, warns = parse_allow(allow_raw.decode("utf-8", "replace"))
        out = {}
        for rev in revs:
            files, ch, _ = commit_input(repo, rev, blobs)
            fs = [f for f in GATE(files, ch, deny) if not allowed(f, rules, files)]
            if fs:
                out[rev] = fs
    finally:
        blobs.close()
    return out, warns


ZERO = "0" * 40


def pre_push_revs(repo: Path, lines: Iterable[str]) -> tuple[str | None, list[str]]:
    """pre-push 훅 표준 입력('<로컬 ref> <로컬 sha> <원격 ref> <원격 sha>' 줄)에서 원격에 아직 없는 커밋(오래된 순).

    원격 sha 가 있고 로컬에 있으면 그 이후만, 새 브랜치(0)나 로컬에 없는 sha 면 어느 원격 추적 ref 에도 없는 커밋 전부.
    pre-commit 훅이 돌지 않은 커밋(옛 백업 브랜치, --no-verify, 다른 곳에서 만든 커밋)을 여기서 잡는다(M7.1)."""
    revs: list[str] = []
    base = None
    for ln in lines:
        parts = ln.split()
        if len(parts) != 4:
            continue
        _lref, lsha, _rref, rsha = parts
        if set(lsha) == {"0"}:
            continue  # 원격 브랜치 삭제
        known = set(rsha) != {"0"} and subprocess.run(
            ["git", "cat-file", "-e", rsha + "^{commit}"], cwd=repo, capture_output=True).returncode == 0
        if known:
            new = git(repo, "rev-list", "--reverse", f"{rsha}..{lsha}").decode().split()
            base = base or rsha
        else:
            new = git(repo, "rev-list", "--reverse", lsha, "--not", "--remotes").decode().split()
        revs += [r for r in new if r not in revs]
    return base, revs


def check_push(repo: Path, lines: Iterable[str], deny: Sequence[str]) -> tuple[dict[str, list[Finding]], list[str]]:
    base, revs = pre_push_revs(repo, lines)
    out: dict[str, list[Finding]] = {}
    if not revs:
        return out, []
    blobs = Blobs(repo)
    try:
        first_parent = git(repo, "rev-parse", "-q", "--verify", revs[0] + "^", check=False).decode().strip() or None
        allow_raw = read_at(repo, base or first_parent or revs[0], ALLOW_FILE, blobs) or b""
        rules, warns = parse_allow(allow_raw.decode("utf-8", "replace"))
        for rev in revs:
            files, ch, _ = commit_input(repo, rev, blobs)
            fs = [f for f in GATE(files, ch, deny) if not allowed(f, rules, files)]
            if fs:
                out[rev] = fs
    finally:
        blobs.close()
    return out, warns


# ---------- Claude Code 훅 ----------

_SPLIT = re.compile(r"&&|\|\||[;|\n]")


def commit_segments(command: str) -> Iterable[tuple[list[str], Path | None]]:
    """셸 명령에서 git commit 부분과 그 -C 폴더. 따옴표 안의 연산자는 shlex 로 넘긴다(완벽한 셸 해석은 아님)."""
    try:
        lex = shlex.shlex(command, posix=True, punctuation_chars=";&|")
        lex.whitespace_split = True
        toks = list(lex)
    except ValueError:
        toks = command.split()
    seg: list[str] = []
    for t in [*toks, ";"]:
        if t and set(t) <= set(";&|"):
            if seg:
                yield from _commit_of(seg)
            seg = []
        else:
            seg.append(t)


def _commit_of(seg: list[str]) -> Iterable[tuple[list[str], Path | None]]:
    if "git" not in seg:
        return
    i = seg.index("git") + 1
    cdir = None
    while i < len(seg) and seg[i].startswith("-"):
        if seg[i] == "-C" and i + 1 < len(seg):
            cdir = Path(seg[i + 1])
            i += 2
        elif seg[i] == "-c" and i + 1 < len(seg):
            i += 2
        else:
            i += 1
    if i < len(seg) and seg[i] == "commit":
        yield seg[i + 1:], cdir


_VALUE_OPTS = {"-m", "-F", "-c", "-C", "-t", "--message", "--file", "--template", "--reuse-message", "--reedit-message", "--author", "--date"}


def _all_flag(args: list[str]) -> bool:
    """git commit 인자에 -a(--all)가 있는지. -am 처럼 묶인 짧은 옵션도 본다. 값을 받는 옵션의 값은 건너뛴다."""
    i = 0
    while i < len(args):
        x = args[i]
        if x == "--":
            return False
        if x in ("-a", "--all"):
            return True
        if x in _VALUE_OPTS:
            i += 2
            continue
        if x.startswith("-") and not x.startswith("--"):
            for ch in x[1:]:
                if ch == "a":
                    return True
                if ch in "mFcCt":
                    break  # 이 글자 뒤는 값이다(-ma 의 a 는 메시지)
        i += 1
    return False


def claude_hook(stdin_text: str, deny: Sequence[str]) -> tuple[int, str]:
    try:
        ev = json.loads(stdin_text or "{}")
    except json.JSONDecodeError:
        return 0, ""
    if ev.get("tool_name") != "Bash":
        return 0, ""
    cmd = (ev.get("tool_input") or {}).get("command") or ""
    cwd = Path(ev.get("cwd") or os.getcwd())
    msgs = []
    for args, cdir in commit_segments(cmd):
        where = cwd / cdir if cdir else cwd
        try:
            repo = repo_root(where)
        except Exception:
            continue
        fs, _ = check_staged(repo, deny, worktree=_all_flag(args))
        if fs:
            import io
            buf = io.StringIO()
            report("커밋 전 검사에서", fs, deny, mask=True, out=buf)
            msgs.append(buf.getvalue())
    if msgs:
        return 2, "".join(msgs) + "유출 의심 파일을 고치거나 스테이징에서 빼고 다시 커밋하세요. 일부러 넣은 가짜 값이면 .leakgate-allow 에 적습니다.\n"
    return 0, ""


# ---------- 설치 ----------

HOOK = """#!/bin/sh
# leak-gate pre-commit 훅(python -m leakgate install-hook 으로 설치)
PYTHONPATH="{src}${{PYTHONPATH:+{sep}$PYTHONPATH}}" exec "{py}" -m leakgate staged
"""

# --gitleaks: 비밀값 형식(API 키·토큰)은 gitleaks 기본 규칙에 맡긴다(README M6.1). 실행 파일이 없으면 막는다(오류는 막음)
# pre-push: git 이 '<원격 이름> <주소>' 를 인자로, 보낼 ref 들을 표준 입력으로 준다
HOOK_PUSH = """#!/bin/sh
# leak-gate pre-push 훅(python -m leakgate install-hook --pre-push 로 설치)
PYTHONPATH="{src}${{PYTHONPATH:+{sep}$PYTHONPATH}}" exec "{py}" -m leakgate pre-push "$@"
"""

HOOK_GL = """#!/bin/sh
# leak-gate pre-commit 훅 + gitleaks(python -m leakgate install-hook --gitleaks 로 설치)
PYTHONPATH="{src}${{PYTHONPATH:+{sep}$PYTHONPATH}}" "{py}" -m leakgate staged || exit $?
GL="{gl}"
if [ ! -f "$GL" ]; then
  echo "leak-gate: gitleaks 실행 파일이 없음: $GL (경로를 고치고 install-hook --force 로 다시 설치)" >&2
  exit 2
fi
exec "$GL" git --pre-commit --staged --redact -v --no-banner -l warn
"""


def install_hook(repo: Path, force: bool, gitleaks: str | None = None, pre_push: bool = False) -> int:
    hooks = Path(git(repo, "rev-parse", "--git-path", "hooks").decode().strip())
    if not hooks.is_absolute():
        hooks = repo / hooks
    target = hooks / ("pre-push" if pre_push else "pre-commit")
    if target.exists() and not force:
        print(f"이미 훅이 있음: {target} (--force 로 덮어씀)", file=sys.stderr)
        return 2
    if gitleaks and not Path(gitleaks).is_file():
        print(f"gitleaks 실행 파일이 없음: {gitleaks}", file=sys.stderr)
        return 2
    hooks.mkdir(parents=True, exist_ok=True)
    src = Path(__file__).resolve().parents[1].as_posix()
    kw = {"src": src, "py": Path(sys.executable).as_posix(), "sep": os.pathsep}
    if pre_push:
        text = HOOK_PUSH.format(**kw)
    else:
        text = HOOK_GL.format(gl=Path(gitleaks).resolve().as_posix(), **kw) if gitleaks else HOOK.format(**kw)
    target.write_text(text, encoding="utf-8", newline="\n")
    target.chmod(0o755)
    print(f"설치함: {target}")
    return 0


# ---------- main ----------

def main(argv: Sequence[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="python -m leakgate")
    ap.add_argument("--deny", help="거부 목록 파일(기본 %%USERPROFILE%%/.leak-gate/denylist.txt)")
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("staged")
    s.add_argument("-a", "--all", action="store_true", help="git commit -a 처럼 수정된 추적 파일도 본다")
    s.add_argument("--mask", action="store_true", help="값을 가린다")
    r = sub.add_parser("range")
    r.add_argument("spec", help="<이전>..<이후> 또는 커밋 하나")
    r.add_argument("--show", action="store_true", help="값을 보여 준다(공개 CI 에서는 쓰지 말 것)")
    sub.add_parser("claude-hook")
    pp = sub.add_parser("pre-push", help="git pre-push 훅이 부름(표준 입력으로 보낼 ref)")
    pp.add_argument("remote", nargs="?")
    pp.add_argument("url", nargs="?")
    i = sub.add_parser("install-hook")
    i.add_argument("repo", nargs="?", default=".")
    i.add_argument("--force", action="store_true")
    i.add_argument("--pre-push", action="store_true", help="pre-commit 대신 pre-push 훅을 설치(M7.1)")
    i.add_argument("--gitleaks", help="gitleaks 실행 파일 경로. 주면 leak-gate 통과 뒤 gitleaks 기본 규칙도 돌린다")
    a = ap.parse_args(argv)

    try:
        if a.cmd == "install-hook":
            return install_hook(repo_root(Path(a.repo)), a.force, a.gitleaks, a.pre_push)
        deny = load_deny(a.deny)
        if a.cmd == "claude-hook":
            code, msg = claude_hook(sys.stdin.read(), deny)
            if msg:
                print(msg, file=sys.stderr, end="")
            return code
        repo = repo_root()
        if a.cmd == "pre-push":
            repo = repo_root()
            found, warns = check_push(repo, sys.stdin.read().splitlines(), deny)
            for w in warns:
                print(f"leak-gate: 허용 목록 경고: {w}", file=sys.stderr)
            if found:
                for rev, fs in found.items():
                    report(f"push 할 커밋 {rev[:7]}", fs, deny, mask=False)
                print("leak-gate: push 를 막음. 위 커밋을 고치거나 해당 브랜치를 보내지 마세요", file=sys.stderr)
                return 1
            return 0
        if a.cmd == "staged":
            fs, warns = check_staged(repo, deny, worktree=a.all)
            for w in warns:
                print(w, file=sys.stderr)
            if fs:
                report("스테이징된 변경", fs, deny, mask=a.mask)
                return 1
            return 0
        found, warns = check_range(repo, a.spec, deny)
        for w in warns:
            print(w, file=sys.stderr)
        for rev, fs in found.items():
            report(rev[:10], fs, deny, mask=not a.show, out=sys.stdout)
        return 1 if found else 0
    except Exception as e:  # 훅이 예외로 죽으면 원인을 보여 주고 막는다(조용히 통과시키지 않음)
        print(f"leak-gate 오류: {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
