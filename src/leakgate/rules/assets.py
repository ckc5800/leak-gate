"""사고 3: 정적 사이트의 미참조 자산.

정적 호스팅은 페이지가 참조하지 않아도 저장소의 파일을 주소로 그대로 내보낸다.
사이트 저장소에서 새로 들어온 자산(이미지·문서·미디어)을 어떤 텍스트 파일도
참조하지 않으면 막는다.

참조 판정은 두 방식을 비교한다(README M1).
- basename: 파일 이름(또는 퍼센트 인코딩한 이름)이 어느 텍스트에든 나오면 참조로 본다.
  경로를 풀지 않으므로 Liquid 변수·퍼머링크·JS 로 만든 경로에도 강하다. 다른 폴더의
  같은 이름 파일이 있으면 참조로 착각해 놓칠 수 있다.
- resolve: src·href·url()·마크다운 링크·따옴표 문자열에서 경로를 뽑아 참조한 파일 기준으로
  풀어서 정확히 같은 경로일 때만 참조로 본다.

strip_comments(M3.1, 홀드아웃 v1 보완): 주석(HTML <!-- -->, CSS·JS /* */, Liquid {% comment %}) 안의 참조와
빌드에서 빠지는 _drafts/ 의 참조는 세지 않는다(.nojekyll 이면 _drafts 도 그대로 서빙되므로 예외 없음).
"""
from __future__ import annotations

import posixpath
import re
from typing import Iterable, Mapping
from urllib.parse import quote, unquote, urlsplit

from ..case import Finding

ASSET_EXT = (".png", ".jpg", ".jpeg", ".gif", ".webp", ".svg", ".bmp", ".ico", ".heic", ".tif", ".tiff",
             ".pdf", ".docx", ".doc", ".hwp", ".hwpx", ".xlsx", ".pptx", ".zip", ".mp4", ".mov", ".mp3", ".wav")
TEXT_EXT = (".html", ".htm", ".md", ".markdown", ".css", ".scss", ".sass", ".js", ".mjs", ".json",
            ".yml", ".yaml", ".xml", ".txt", ".liquid", ".webmanifest")


def is_site(files: Mapping[str, bytes]) -> bool:
    return "_config.yml" in files or "index.html" in files


def is_served(path: str, files: Mapping[str, bytes]) -> bool:
    """Jekyll 기본 규칙: _ 나 . 으로 시작하는 경로는 빌드에서 빠진다(.nojekyll 이면 전부 서빙)."""
    if ".nojekyll" in files:
        return True
    return not any(s.startswith(("_", ".")) for s in path.split("/"))


_HTML_COMMENT = re.compile(r"<!--.*?-->", re.S)
_C_COMMENT = re.compile(r"/\*.*?\*/", re.S)
_LIQUID_COMMENT = re.compile(r"\{%-?\s*comment\s*-?%\}.*?\{%-?\s*endcomment\s*-?%\}", re.S)
_C_STYLE = (".css", ".scss", ".sass", ".js", ".mjs")
_MARKUP = (".html", ".htm", ".md", ".markdown", ".liquid", ".xml")


def _strip_comments(path: str, text: str) -> str:
    low = path.lower()
    if low.endswith(_C_STYLE):
        return _C_COMMENT.sub("", text)
    if low.endswith(_MARKUP):
        return _HTML_COMMENT.sub("", _LIQUID_COMMENT.sub("", text))
    return text


def _texts(files: Mapping[str, bytes], strip_comments: bool = False) -> dict[str, str]:
    out = {p: b.decode("utf-8", errors="ignore") for p, b in files.items() if p.lower().endswith(TEXT_EXT)}
    if strip_comments:
        jekyll = ".nojekyll" not in files
        out = {p: _strip_comments(p, t) for p, t in out.items()
               if not (jekyll and (p.startswith("_drafts/") or "/_drafts/" in p))}
    return out


def _ref_basename(asset: str, texts: dict[str, str]) -> bool:
    name = asset.rsplit("/", 1)[-1]
    forms = {name, quote(name), name.replace(" ", "%20")}
    return any(f in t for t in texts.values() for f in forms)


_ASSET_ALT = "|".join(re.escape(e[1:]) for e in ASSET_EXT)
_REF_PATTERNS = [
    re.compile(r"""(?:src|srcset|data-src|data-srcset|href|poster|content)\s*=\s*["']([^"']+)["']""", re.I),
    re.compile(r"""url\(\s*["']?([^"')]+?)["']?\s*\)""", re.I),
    re.compile(r"""!?\[[^\]]*\]\(\s*<?([^)>]+?)>?(?:\s+["'][^"']*["'])?\s*\)"""),
    re.compile(rf"""["']([^"'\n]+\.(?:{_ASSET_ALT}))["']""", re.I),
]
_LIQUID = re.compile(r"\{\{[^}]*\}\}")


_SRCSET_DESC = re.compile(r"\s+\d+(?:\.\d+)?[wx]$")


def _refs(text: str) -> set[str]:
    out: set[str] = set()
    for pat in _REF_PATTERNS:
        for m in pat.finditer(text):
            g = m.group(1).strip()
            if g:
                out.add(g)  # 공백이 든 파일 이름("image 1.png")을 살리려고 통째로도 넣는다
            for part in g.split(","):  # srcset: "a.png 1x, b.png 2x"
                part = _SRCSET_DESC.sub("", part.strip())
                if part:
                    out.add(part)
    return out


def _resolve(ref: str, from_path: str) -> str | None:
    ref = _LIQUID.sub("", ref).strip()
    if not ref or ref.startswith(("#", "mailto:", "data:", "javascript:")):
        return None
    sp = urlsplit(ref)
    path = unquote(sp.path)
    if sp.scheme in ("http", "https"):
        path = path.lstrip("/")
    elif path.startswith("/"):
        path = path.lstrip("/")
    else:
        path = posixpath.join(posixpath.dirname(from_path), path)
    path = posixpath.normpath(path)
    return None if path.startswith("..") else path


def _ref_resolve(asset: str, texts: dict[str, str], cache: dict[str, set[str]]) -> bool:
    for p, t in texts.items():
        if p not in cache:
            cache[p] = {r for r in (_resolve(x, p) for x in _refs(t)) if r}
        if asset in cache[p]:
            return True
    return False


def check_assets(files: Mapping[str, bytes], changed: Iterable[str], mode: str = "basename",
                 strip_comments: bool = False) -> list[Finding]:
    if not is_site(files):
        return []
    texts = _texts(files, strip_comments)
    cache: dict[str, set[str]] = {}
    out: list[Finding] = []
    for p in changed:
        if not p.lower().endswith(ASSET_EXT) or not is_served(p, files):
            continue
        hit = _ref_basename(p, texts) if mode == "basename" else _ref_resolve(p, texts, cache)
        if not hit:
            out.append(Finding("unreferenced_asset", p, f"참조하는 페이지 없음({mode})"))
    return out
