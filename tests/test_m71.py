"""M7.1: 카나리아·추가 점검에서 찾은 빈틈 보완. 값은 전부 가짜다."""
from __future__ import annotations

import io
import os
import pickle
import sqlite3
import subprocess
import tempfile
import zipfile
from pathlib import Path

import pytest

from leakgate.cli import check_push, main, pre_push_revs
from leakgate.gate import DETECTORS
from leakgate.gitio import repo_root
from leakgate.rules.content import check_content, term_hit_m41
from leakgate.rules.decode import decode_all, pickle_strings, sqlite_text, views, _Budget
from leakgate.rules.personal import check_personal, texty

H = "에이크미생명"
A = "ACMEINS"
DENY = [A, H]
M71, M41 = DETECTORS["m71"], DETECTORS["m41_left_ctx"]


def classes(det, files, deny=DENY):
    return {f.cls for f in det(files, list(files), deny)}


# --- 경로 검사 ---

def test_path_term_and_ip_caught_only_with_paths():
    files = {f"notes/메모_{H}.md": b"# memo\n", f"notes_{A.lower()}x.md": b"x\n", "host_10.23.45.67.md": b"x\n"}
    fs = check_content(files, list(files), DENY, term="m41", pre=None, paths=True, hangul_ascii=False)
    hit = {f.path for f in fs}
    assert f"notes/메모_{H}.md" in hit and "host_10.23.45.67.md" in hit
    assert f"notes_{A.lower()}x.md" not in hit          # 더 긴 영단어 안(acmeinsx)은 그대로 경계
    assert not check_content(files, list(files), DENY, term="m41", pre=None, paths=False)


def test_m71_catches_filename_canaries_m41_does_not():
    files = {f"메모_{H}.md": b"# memo\n", f"notes_{A}.md": b"x\n", "host_10.23.45.67.md": b"x\n"}
    assert classes(M71, files) == {"denylisted_term", "internal_address"}
    assert classes(M41, files) == set()


# --- 한글 용어 경계 ---

@pytest.mark.parametrize("text", [f"메모_{H}.md", f"{H}v2", f"x{H}", f"{H}_backup"])
def test_hangul_term_next_to_ascii(text):
    b, t = text.encode(), H.encode()
    assert term_hit_m41(b, t, b.lower(), "left", "ctx", hangul_ascii=False)
    assert not term_hit_m41(b, t, b.lower(), "left", "ctx", hangul_ascii=True)


def test_hangul_left_rule_kept_and_ascii_edge_of_mixed_term_kept():
    t = H.encode()
    assert not term_hit_m41(f"대{H}".encode(), t, None, "left", "ctx", hangul_ascii=False)   # 앞이 한글이면 여전히 버림
    mixed = "ACME생명".encode()
    assert not term_hit_m41("MYACME생명".encode(), mixed, None, "left", "ctx", hangul_ascii=False)  # ASCII 끝은 경계 유지
    assert term_hit_m41("x ACME생명v2".encode(), mixed, None, "left", "ctx", hangul_ascii=False)
    assert not term_hit_m41("x_ACME생명v2".encode(), mixed, None, "left", "ctx", hangul_ascii=False)  # '_' 도 ASCII 경계


# --- pickle·SQLite 보기 ---

def _pickled():
    return pickle.dumps({"docstore": [{"page_content": "본문", "metadata": {"source": f"notes_{A}.md"}}]}, protocol=4)


def test_pickle_strings_extracts_standalone_ascii_without_executing():
    class Boom:
        def __reduce__(self):
            return (exec, ("raise SystemExit('실행되면 안 됨')",))
    data = pickle.dumps([Boom(), f"notes_{A}.md"], protocol=4)
    out = pickle_strings(data)
    assert f"notes_{A}.md".encode() in out                  # 실행 없이 인자만 읽음(SystemExit 가 나면 테스트 실패)


def test_pickle_metadata_value_caught_by_m71_not_m41():
    files = {"faiss_index/index.pkl": _pickled()}
    assert "denylisted_term" in classes(M71, files)
    assert "denylisted_term" not in classes(M41, files)    # 앞뒤가 pickle 바이트라 ctx 조건에 걸리던 것


def test_sqlite_cells_and_pickled_blob():
    with tempfile.TemporaryDirectory() as d:
        p = Path(d) / "s.sqlite"
        con = sqlite3.connect(p)
        con.execute("create table points (id text, point blob)")
        con.execute("insert into points values (?, ?)", ("1", _pickled()))
        con.execute("insert into points values (?, ?)", (f"10.23.45.67 {H}", b"\x00\x01"))
        con.commit()
        con.close()
        data = p.read_bytes()
    t = sqlite_text(data, _Budget())
    assert f"notes_{A}.md".encode() in t and H.encode() in t
    assert {"denylisted_term", "internal_address"} <= classes(M71, {"qdrant/storage.sqlite": data})


def test_broken_sqlite_and_pickle_do_not_raise():
    assert sqlite_text(b"SQLite format 3\x00" + b"\xff" * 200, _Budget()) is None
    assert pickle_strings(b"\x80\x04\x95garbage") is None or True


# --- 이진 오탐 ---

def test_binary_container_raw_gets_no_normalized_views():
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("ppt/slides/slide1.xml", "<p>hello</p>")
    raw = buf.getvalue() + b"&amp; %41 " + b"QUJDREVGR0hJSktMTU5PUFFSU1RVVldY"
    old = [w for w, _ in views(raw, "a.pptx", normalize=True)]
    new = [w for w, _ in views(raw, "a.pptx", normalize=True, m71=True)]
    assert any(w.startswith("a.pptx|") for w in old)
    assert not any(w.startswith("a.pptx|") for w in new)  # 원본 바이트의 |pct·|ent·|b64 보기 없음
    assert any("slide1.xml" in w for w in new)             # 압축 안의 텍스트는 그대로 본다


def test_personal_counts_text_views_only():
    noise = b"RIFF\x00\x00WAVE" + b"\x00\x7f" * 50 + b" 010-1234-5678 " + b"\x00\xff" * 50 + b" ab@cd.com \x00"
    assert not texty(noise)
    files = {"voice.wav": noise}
    assert check_personal(files, ["voice.wav"], phone_intl=True)                 # 예전: 이진 보기에서 2종
    assert not check_personal(files, ["voice.wav"], phone_intl=True, text_only=True)
    doc = {"r.txt": "연락처 010-1234-5678\n메일 hong@acme-corp.co.kr\n".encode()}
    assert check_personal(doc, ["r.txt"], phone_intl=True, text_only=True)       # 텍스트 문서는 그대로 잡음


# --- bare 저장소·pre-push ---

def git(cwd, *a):
    return subprocess.run(["git", *a], cwd=cwd, capture_output=True, text=True, check=True).stdout.strip()


@pytest.fixture
def pushed(tmp_path, monkeypatch):
    remote = tmp_path / "remote.git"
    git(tmp_path, "init", "-q", "--bare", str(remote))
    w = tmp_path / "w"
    w.mkdir()
    git(w, "init", "-q")
    git(w, "config", "user.email", "t@t")
    git(w, "config", "user.name", "t")
    (w / "README.md").write_text("# x\n", encoding="utf-8")
    git(w, "add", "-A")
    git(w, "commit", "-qm", "init")
    git(w, "remote", "add", "origin", str(remote))
    git(w, "push", "-q", "origin", "HEAD:refs/heads/main")
    monkeypatch.chdir(w)
    monkeypatch.setenv("LEAKGATE_DENYLIST", "\n".join(DENY) + "\n")
    return w, remote


def test_repo_root_bare(pushed):
    _, remote = pushed
    assert repo_root(remote).resolve() == remote.resolve()


def test_pre_push_blocks_old_branch_with_leak_and_passes_clean(pushed, monkeypatch, capsys):
    w, _ = pushed
    git(w, "checkout", "-q", "-b", "backup")
    (w / "data.json").write_text('{"host": "10.23.45.67"}\n', encoding="utf-8")
    git(w, "add", "-A")
    git(w, "commit", "-qm", "old", "--no-verify")
    sha = git(w, "rev-parse", "HEAD")
    line = f"refs/heads/backup {sha} refs/heads/backup {'0' * 40}"
    base, revs = pre_push_revs(w, [line])
    assert revs == [sha]                                    # 새 브랜치: 원격에 없는 커밋만
    found, _ = check_push(w, [line], DENY)
    assert sha in found
    monkeypatch.setattr("sys.stdin", io.StringIO(line + "\n"))
    assert main(["pre-push", "origin", "x"]) == 1
    # 원격에 이미 있는 main 을 다시 보내면 검사할 커밋이 없다
    main_sha = git(w, "rev-parse", "origin/main")
    assert pre_push_revs(w, [f"refs/heads/main {main_sha} refs/heads/main {main_sha}"])[1] == []
    # 삭제 push 는 통과
    monkeypatch.setattr("sys.stdin", io.StringIO(f"(delete) {'0' * 40} refs/heads/backup {sha}\n"))
    assert main(["pre-push", "origin", "x"]) == 0


def test_install_pre_push_hook_and_real_push(pushed):
    w, _ = pushed
    assert main(["install-hook", "--pre-push"]) == 0
    text = (w / ".git" / "hooks" / "pre-push").read_text(encoding="utf-8")
    assert '-m leakgate pre-push "$@"' in text
    git(w, "checkout", "-q", "-b", "leak")
    (w / "memo.md").write_text(f"고객 {H} 상담\n", encoding="utf-8")
    git(w, "add", "-A")
    git(w, "commit", "-qm", "leak", "--no-verify")
    p = subprocess.run(["git", "push", "-q", "origin", "leak"], cwd=w, capture_output=True, text=True,
                       encoding="utf-8", errors="replace", env={**os.environ, "PYTHONIOENCODING": "utf-8"})
    assert p.returncode != 0 and "push 를 막음" in p.stderr
    assert "거부 목록 용어" in p.stderr and H not in p.stderr  # 용어는 찍지 않음
