"""구조 규칙의 동작 명세. 벤치 케이스(고정 49개)와 별개로, 두 참조 판정 방식이 갈리는 지점을 고정한다."""
from __future__ import annotations

import pytest

from leakgate.rules import check_assets, check_paths

SITE = {"_config.yml": b"title: x\n"}


def _flag(files, changed, mode):
    return [f.path for f in check_assets(files, changed, mode)]


# ---------- 경로 오염 ----------

@pytest.mark.parametrize("path", [
    "%SystemDrive%/ProgramData/x.db",
    "a/%ProgramFiles(x86)%/b.txt",
    "${HOME}/.cache/x",
    "$HOME/x",
    "~/.cache/huggingface/token",
    "assets/Thumbs.db",
    "THUMBS.DB",
    "data/desktop.ini",
    ".DS_Store",
    "docs/~$이력서.docx",
    "docs/._photo.jpg",
    "docs/.~lock.report.odt#",
])
def test_path_pollution_positive(path):
    assert check_paths([path]), path


@pytest.mark.parametrize("path", [
    "docs/100%.md",          # % 하나
    "docs/incidents.md",
    "src/tilde~notes.md",    # ~ 가 이름 중간
    "notes/~draft.md",       # ~$ 가 아님
    ".gitignore",
    "src/price$.py",         # 파일 이름의 $ 는 보지 않음(폴더만)
])
def test_path_pollution_negative(path):
    assert not check_paths([path]), path


# ---------- 미참조 자산: 두 방식이 같게 동작하는 곳 ----------

@pytest.mark.parametrize("mode", ["basename", "resolve"])
def test_non_site_repo_is_ignored(mode):
    assert _flag({"README.md": b"x", "fig.png": b""}, ["fig.png"], mode) == []


@pytest.mark.parametrize("mode", ["basename", "resolve"])
def test_not_served_paths_are_ignored_unless_nojekyll(mode):
    files = {**SITE, "_drafts/a.png": b""}
    assert _flag(files, ["_drafts/a.png"], mode) == []
    assert _flag({**files, ".nojekyll": b""}, ["_drafts/a.png"], mode) == ["_drafts/a.png"]


@pytest.mark.parametrize("mode", ["basename", "resolve"])
@pytest.mark.parametrize("page", [
    b'<img src="/assets/images/image%201.png">',                       # 퍼센트 인코딩
    b'<img src="/assets/images/image 1.png">',                         # 공백
    b"<img src=\"{{ site.baseurl }}/assets/images/image 1.png\">",     # Liquid 접두
    b"{{ '/assets/images/image 1.png' | relative_url }}",              # Liquid 필터
    b'<img srcset="/assets/images/image 1.png 1x, /assets/images/b.png 2x">',
])
def test_reference_forms(mode, page):
    files = {**SITE, "index.html": page, "assets/images/image 1.png": b""}
    assert _flag(files, ["assets/images/image 1.png"], mode) == []


@pytest.mark.parametrize("mode", ["basename", "resolve"])
def test_comma_in_file_name(mode):
    # 실제 포트폴리오에 쉼표가 든 논문 파일 이름이 있다. srcset 처럼 쉼표로 쪼개면 놓친다
    name = "assets/papers/비정형, 정형 데이터.pdf"
    files = {**SITE, "pub.html": f'<a href="/{name}">pdf</a>'.encode(), name: b""}
    assert _flag(files, [name], mode) == []


# ---------- 두 방식이 갈리는 곳 ----------

def test_same_name_in_other_folder_basename_misses_resolve_catches():
    # 노션 내보내기는 이름이 'image N.png' 로 흔하다. 다른 폴더의 같은 이름이 참조돼 있으면
    # basename 은 참조로 착각해 놓친다
    files = {**SITE, "index.html": b'<img src="/assets/images/image 1.png">',
             "assets/images/image 1.png": b"", "assets/notion/image 1.png": b""}
    assert _flag(files, ["assets/notion/image 1.png"], "basename") == []
    assert _flag(files, ["assets/notion/image 1.png"], "resolve") == ["assets/notion/image 1.png"]


def test_relative_reference_resolved_from_referencing_file():
    files = {**SITE, "projects/c.html": b'<img src="../assets/images/c.png">', "assets/images/c.png": b"",
             "projects/assets/images/c.png": b""}
    assert _flag(files, ["assets/images/c.png"], "resolve") == []
    assert _flag(files, ["projects/assets/images/c.png"], "resolve") == ["projects/assets/images/c.png"]


def test_known_limit_js_built_path_is_flagged_by_both():
    # 스크립트에서 이어 붙여 만든 경로는 두 방식 모두 참조로 못 본다(알려진 한계, 오탐)
    files = {**SITE, "app.js": b'img.src = "/assets/images/" + name + ".png";', "assets/images/hero.png": b""}
    for mode in ("basename", "resolve"):
        assert _flag(files, ["assets/images/hero.png"], mode) == ["assets/images/hero.png"]
