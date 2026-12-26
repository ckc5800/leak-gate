"""git 에서 게이트 입력(files, changed)을 만든다. 이력 재생(bench.history)과 CLI(leakgate.cli)가 같이 쓴다.

files 는 그 시점 저장소 전체다. 바뀐 파일은 확장자와 상관없이 실제 바이트를, 나머지는 참조 판정에 필요한
텍스트 파일만 내용을 넣고 그 밖은 존재만(b"") 넣는다.
"""
from __future__ import annotations

import os
import subprocess
from pathlib import Path

from .rules.assets import TEXT_EXT

MAX_BLOB = 30 * 1024 * 1024  # 이보다 큰 변경 파일은 내용 대신 존재만 넘긴다
CONTEXT_NAMES = ("_config.yml", ".nojekyll")


def git(repo: Path, *args: str, check: bool = True) -> bytes:
    return subprocess.run(["git", "-c", "core.quotepath=off", *args], cwd=repo,
                          capture_output=True, check=check).stdout


class Blobs:
    """git cat-file --batch 하나를 띄워 두고 blob 을 sha 로 캐시해 읽는다."""

    def __init__(self, repo: Path):
        self.p = subprocess.Popen(["git", "cat-file", "--batch"], cwd=repo,
                                  stdin=subprocess.PIPE, stdout=subprocess.PIPE)
        self.cache: dict[str, bytes] = {}

    def get(self, sha: str) -> bytes:
        if sha in self.cache:
            return self.cache[sha]
        self.p.stdin.write(sha.encode() + b"\n")
        self.p.stdin.flush()
        header = self.p.stdout.readline().split()
        if len(header) < 3 or header[1] == b"missing":
            raise KeyError(sha)
        size = int(header[2])
        data = self.p.stdout.read(size)
        self.p.stdout.read(1)
        self.cache[sha] = data
        return data

    def close(self) -> None:
        self.p.stdin.close()
        self.p.wait()


def tree(repo: Path, rev: str) -> dict[str, tuple[str, int]]:
    """경로 → (blob sha, 크기). 서브모듈(commit 개체)은 뺀다."""
    out = {}
    for rec in git(repo, "ls-tree", "-r", "-l", "-z", rev).split(b"\0"):
        if not rec:
            continue
        meta, path = rec.split(b"\t", 1)
        _mode, typ, sha, size = meta.split()
        if typ == b"blob":
            out[path.decode("utf-8")] = (sha.decode(), int(size))
    return out


def changed_paths(repo: Path, rev: str) -> list[str]:
    """커밋이 첫 부모 대비 추가·수정·이름 바꾼 경로(첫 커밋은 전부)."""
    raw = git(repo, "diff-tree", "-r", "--root", "--no-commit-id", "--name-status", "-z",
              "--diff-filter=AMRC", "-M", "--first-parent", "-m", rev).split(b"\0")
    paths, i = [], 0
    while i < len(raw) and raw[i]:
        status = raw[i].decode()
        if status[0] in "RC":
            paths.append(raw[i + 2].decode("utf-8"))
            i += 3
        else:
            paths.append(raw[i + 1].decode("utf-8"))
            i += 2
    return list(dict.fromkeys(paths))


def _needs_content(p: str) -> bool:
    return p.lower().endswith(TEXT_EXT) or p in CONTEXT_NAMES


def commit_input(repo: Path, rev: str, blobs: Blobs) -> tuple[dict[str, bytes], list[str], int]:
    """(files, changed, 내용 대신 존재만 넘긴 큰 파일 수)."""
    ch = changed_paths(repo, rev)
    files: dict[str, bytes] = {}
    big = 0
    for p, (sha, size) in tree(repo, rev).items():
        if p in ch:
            if size > MAX_BLOB:
                big += 1
                files[p] = b""
            else:
                files[p] = blobs.get(sha)
        elif _needs_content(p):
            files[p] = blobs.get(sha)
        else:
            files[p] = b""
    return files, [p for p in ch if p in files], big


def _index(repo: Path) -> dict[str, str]:
    """인덱스의 경로 → blob sha(병합 충돌 중인 경로는 stage 0 이 없어 빠진다)."""
    out = {}
    for rec in git(repo, "ls-files", "-s", "-z").split(b"\0"):
        if not rec:
            continue
        meta, path = rec.split(b"\t", 1)
        mode, sha, stage = meta.split()
        if stage == b"0" and mode != b"160000":
            out[path.decode("utf-8")] = sha.decode()
    return out


def _has_head(repo: Path) -> bool:
    return subprocess.run(["git", "rev-parse", "--verify", "-q", "HEAD"], cwd=repo,
                          capture_output=True).returncode == 0


def staged_input(repo: Path, blobs: Blobs, worktree: bool = False) -> tuple[dict[str, bytes], list[str]]:
    """다음 커밋이 될 내용. worktree=True 면 `git commit -a` 처럼 수정된 추적 파일의 작업 폴더 내용도 넣는다."""
    idx = _index(repo)
    if _has_head(repo):
        raw = git(repo, "diff", "--cached", "--name-only", "-z", "--diff-filter=AMRC", "-M", "HEAD")
        ch = [p.decode("utf-8") for p in raw.split(b"\0") if p]
    else:
        ch = list(idx)
    over: dict[str, bytes] = {}
    if worktree:
        raw = git(repo, "diff", "--name-only", "-z", "--diff-filter=AM")
        for p in (q.decode("utf-8") for q in raw.split(b"\0") if q):
            fp = repo / p
            if fp.is_file():
                over[p] = fp.read_bytes()
                if p not in ch:
                    ch.append(p)
    files: dict[str, bytes] = {}
    for p, sha in idx.items():
        if p in over:
            files[p] = over[p]
        elif p in ch or _needs_content(p):
            files[p] = blobs.get(sha)
        else:
            files[p] = b""
    return files, [p for p in dict.fromkeys(ch) if p in files]


def read_at(repo: Path, rev: str | None, path: str, blobs: Blobs) -> bytes | None:
    """rev 의 파일(rev=None 이면 인덱스의 것). 없으면 None."""
    if rev is None:
        sha = _index(repo).get(path)
        return blobs.get(sha) if sha else None
    out = subprocess.run(["git", "rev-parse", "-q", "--verify", f"{rev}:{path}"], cwd=repo,
                         capture_output=True, text=True)
    if out.returncode != 0:
        return None
    return blobs.get(out.stdout.strip())


def repo_root(start: Path | None = None) -> Path:
    """작업 트리 최상위. bare 저장소(CI 미러 등)면 git 폴더 자체를 돌려준다(M7.1, range·pre-push 용)."""
    cwd = start or Path(os.getcwd())
    out = subprocess.run(["git", "rev-parse", "--show-toplevel"], cwd=cwd, capture_output=True, text=True)
    if out.returncode == 0 and out.stdout.strip():
        return Path(out.stdout.strip())
    bare = subprocess.run(["git", "rev-parse", "--is-bare-repository"], cwd=cwd, capture_output=True, text=True)
    if bare.returncode == 0 and bare.stdout.strip() == "true":
        gd = subprocess.run(["git", "rev-parse", "--absolute-git-dir"], cwd=cwd, capture_output=True, text=True,
                            check=True)
        return Path(gd.stdout.strip())
    raise subprocess.CalledProcessError(out.returncode, out.args, out.stdout, out.stderr)
