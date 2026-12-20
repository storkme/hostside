#!/usr/bin/env python3
"""Generate the hostside documentation site under site/docs/ from Markdown."""

from __future__ import annotations

import argparse
import dataclasses
import html
import json
import keyword
import os
import posixpath
import re
import subprocess
import sys
import tomllib
from pathlib import Path
from typing import Callable

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_MANIFEST = Path(__file__).resolve().parent / "nav.toml"
OUT_DIR = ROOT / "site" / "docs"
# The index of the site for language models (llmstxt.org), written beside the
# home page so that it is served at https://hostside.dev/llms.txt.
LLMS_TXT = "llms.txt"

INLINE_HTML_TAGS = frozenset({
    "a", "abbr", "b", "br", "cite", "code", "del", "dfn", "em", "i",
    "img", "ins", "kbd", "mark", "q", "s", "samp", "small", "span",
    "strong", "sub", "sup", "time", "u", "var", "wbr",
})

BLOCK_HTML_TAGS = frozenset({
    "aside", "blockquote", "details", "div", "dl", "figure", "hr",
    "pre", "section", "svg", "table",
})

ESCAPABLE_PUNCT = set(r"""!"#$%&'()*+,-./:;<=>?@[\]^_`{|}~""")

ATX_RE = re.compile(r"^(#{1,6})(?:[ \t]+(.*?))?[ \t]*#*[ \t]*$")
FENCE_RE = re.compile(r"^([ \t]{0,3})(`{3,}|~{3,})[ \t]*(.*)$")
HR_RE = re.compile(r"^[ \t]{0,3}(?:(?:\*[ \t]*){3,}|(?:-[ \t]*){3,}|(?:_[ \t]*){3,})$")
UL_RE = re.compile(r"^([ \t]*)([-*+])[ \t]+(.*)$")
OL_RE = re.compile(r"^([ \t]*)(\d{1,9})([.)])[ \t]+(.*)$")
TABLE_SEP_RE = re.compile(r"^[ \t]*\|?[ \t]*:?-{1,}:?[ \t]*(?:\|[ \t]*:?-{1,}:?[ \t]*)+\|?[ \t]*$")
HTML_ID_RE = re.compile(r"""\bid=["']([^"']+)["']""")


@dataclasses.dataclass(frozen=True)
class PageSpec:
    section: str
    slug: str
    title: str
    source: str
    start_heading: str | None = None
    end_heading: str | None = None
    # Site-only first heading. When set, it replaces the Markdown source's
    # own H1 on the site (the source keeps its H1 for GitHub).
    h1: str | None = None
    # The page ends with the "Every merge" section: a placeholder in the
    # committed page, filled in by `build.py --merges` when the site is published.
    merges: bool = False


@dataclasses.dataclass(frozen=True)
class Manifest:
    github_base: str
    sections: tuple[tuple[str, tuple[PageSpec, ...]], ...]

    @property
    def pages(self) -> list[PageSpec]:
        result: list[PageSpec] = []
        for _, sec_pages in self.sections:
            result.extend(sec_pages)
        return result


def load_manifest(path: Path = DEFAULT_MANIFEST) -> Manifest:
    with path.open("rb") as fh:
        raw = tomllib.load(fh)
    github_base = raw["github_base"]
    if not github_base.endswith("/"):
        github_base += "/"
    sections: list[tuple[str, tuple[PageSpec, ...]]] = []
    seen_slugs: set[str] = set()
    for sec in raw["sections"]:
        sec_title = sec["title"]
        pages: list[PageSpec] = []
        for entry in sec["pages"]:
            slug = entry["slug"]
            if slug in seen_slugs:
                raise ValueError(f"duplicate slug in manifest: {slug}")
            seen_slugs.add(slug)
            pages.append(
                PageSpec(
                    section=sec_title,
                    slug=slug,
                    title=entry["title"],
                    source=entry["source"],
                    start_heading=entry.get("start_heading"),
                    end_heading=entry.get("end_heading"),
                    h1=entry.get("h1"),
                    merges=bool(entry.get("merges", False)),
                )
            )
        sections.append((sec_title, tuple(pages)))
    return Manifest(github_base=github_base, sections=tuple(sections))


def escape_text(text: str) -> str:
    return html.escape(text, quote=False)


def escape_attr(text: str) -> str:
    return html.escape(text, quote=True)


# ---------------------------------------------------------------------------
# Build-time syntax highlighting (tokenizes raw text, escapes every token)
# ---------------------------------------------------------------------------

LANG_ALIASES: dict[str, str] = {
    "toml": "toml",
    "sh": "sh",
    "bash": "sh",
    "shell": "sh",
    "zsh": "sh",
    "console": "sh",
    "json": "json",
    "jsonl": "json",
    "ndjson": "json",
    "python": "python",
    "py": "python",
    "rust": "rust",
    "rs": "rust",
    "http": "http",
    "text": "text",
    "txt": "text",
    "plain": "text",
    "plaintext": "text",
}

SH_KEYWORDS: frozenset[str] = frozenset({
    "if", "then", "else", "elif", "fi",
    "for", "in", "do", "done",
    "while", "until", "case", "esac",
    "function", "select",
    "export", "local", "readonly", "unset",
    "return", "break", "continue", "exit",
    "true", "false",
})

SH_CMD_POS_KEYWORDS: frozenset[str] = frozenset({
    "then", "else", "do", "export", "local", "readonly",
})

SH_INFER_COMMANDS: frozenset[str] = frozenset({
    "awk", "cargo", "cat", "cd", "chmod", "chown", "cp", "curl",
    "docker", "echo", "export", "for", "git", "grep", "if", "install",
    "journalctl", "kill", "ln", "local", "ls", "mkdir", "mv", "npm",
    "npx", "pip", "pip3", "printf", "python", "python3", "rm", "scp",
    "sed", "setsid", "sleep", "source", "ssh", "sudo", "systemctl",
    "tar", "tee", "timeout", "unset", "while",
})

PY_KEYWORDS: frozenset[str] = frozenset(keyword.kwlist)

RUST_KEYWORDS: frozenset[str] = frozenset({
    "as", "async", "await", "break", "const", "continue", "crate", "dyn",
    "else", "enum", "extern", "false", "fn", "for", "if", "impl", "in",
    "let", "loop", "match", "mod", "move", "mut", "pub", "ref", "return",
    "self", "Self", "static", "struct", "super", "trait", "true", "type",
    "unsafe", "use", "where", "while",
})

RUST_PRIM_TYPES: frozenset[str] = frozenset({
    "bool", "char", "str",
    "u8", "u16", "u32", "u64", "u128", "usize",
    "i8", "i16", "i32", "i64", "i128", "isize",
    "f32", "f64",
})

_TOML_SECTION_LINE_RE = re.compile(r"^\s*\[\[?[^\[\]\n]+\]?\]\s*(?:#.*)?$")
_TOML_SPACED_KV_RE = re.compile(
    r"""^\s*(?:[A-Za-z0-9_-]+|"[^"\n]+"|'[^'\n]+')"""
    r"""(?:\s*\.\s*(?:[A-Za-z0-9_-]+|"[^"\n]+"|'[^'\n]+'))*\s+=\s+\S"""
)
_SH_SHEBANG_RE = re.compile(r"^#!\s*(?:/usr/bin/env\s+)?(?:/\S*/)?(?:ba|z)?sh\b")
_SH_ENV_PREFIX_RE = re.compile(r"^(?:[A-Z_][A-Z0-9_]*=\S+(?:\s+|$))+")
_SH_FIRST_WORD_RE = re.compile(r"^([A-Za-z_][A-Za-z0-9_-]*)(?:\s|$)")

_JSON_STRING_RE = re.compile(r'"(?:\\.|[^"\\\n])*"')
_JSON_NUMBER_RE = re.compile(r"-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][+-]?\d+)?")
_JSON_KW_RE = re.compile(r"\b(?:true|false|null)\b")

_TOML_BARE_KEY_RE = re.compile(r"[A-Za-z0-9_-]+")
_TOML_DATETIME_RE = re.compile(
    r"\d{4}-\d{2}-\d{2}(?:[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})?)?"
)
_TOML_NUMBER_RE = re.compile(
    r"(?:0x[0-9a-fA-F_]+|0o[0-7_]+|0b[01_]+|"
    r"[+-]?(?:inf|nan)\b|"
    r"[+-]?\d[\d_]*(?:\.\d[\d_]*)?(?:[eE][+-]?\d[\d_]*)?)"
)

_SH_HEREDOC_RE = re.compile(
    r"""(<<-?)([ \t]*)(?:"([^"\n]+)"|'([^'\n]+)'|(\\?)([A-Za-z_][A-Za-z0-9_]*))"""
)
_SH_VAR_RE = re.compile(r"\$\{[^}\n]+\}|\$[A-Za-z_][A-Za-z0-9_]*|\$[@*?!#$0-9-]")
_SH_ASSIGN_RE = re.compile(r"([A-Za-z_][A-Za-z0-9_]*)(\+?=)")
_SH_OP_RE = re.compile(r"\d*>&\d+|&&|\|\||;;|>>|<<-|<<|[|;&><(){}]")

_PY_DECORATOR_RE = re.compile(r"@[A-Za-z_][A-Za-z0-9_.]*")
_PY_STR_PREFIX_RE = re.compile(r'([rRbBuUfF]{0,2})("""|\'\'\'|"|\')')
_PY_NUMBER_RE = re.compile(
    r"(?:0[xX][0-9a-fA-F_]+|0[oO][0-7_]+|0[bB][01_]+|"
    r"\d[\d_]*(?:\.\d[\d_]*)?(?:[eE][+-]?\d[\d_]*)?[jJ]?|\.\d[\d_]*(?:[eE][+-]?\d[\d_]*)?[jJ]?)"
)
_PY_OP_RE = re.compile(r"->|==|!=|<=|>=|:=|\*\*|//|[+\-*/%&|^]=|<<|>>|[{}()\[\]:,.;=+\-*/%<>&|^~!]")

_RUST_RAW_STR_RE = re.compile(r'b?r(#*)"')
_RUST_STR_RE = re.compile(r'b?"(?:\\.|[^"\\])*"', re.DOTALL)
_RUST_CHAR_RE = re.compile(r"b?'(?:\\(?:x[0-9a-fA-F]{2}|u\{[0-9a-fA-F_]+\}|.)|[^'\\\n])'")
_RUST_LIFETIME_RE = re.compile(r"'(?:_[A-Za-z0-9_]*|[A-Za-z][A-Za-z0-9_]*)\b")
_RUST_NUMBER_RE = re.compile(
    r"(?:0x[0-9a-fA-F_]+|0o[0-7_]+|0b[01_]+|"
    r"\d[\d_]*(?:\.(?!\.)\d[\d_]*)?(?:[eE][+-]?\d[\d_]*)?)"
    r"(?:(?:u|i)(?:8|16|32|64|128|size)|f(?:32|64))?"
)
_RUST_OP_RE = re.compile(r"::|->|=>|\.\.=|\.\.|&&|\|\||==|!=|<=|>=|[{}()\[\];,:.=&*<>!?+\-/%|]")

_HTTP_REQ_RE = re.compile(
    r"^(GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS|CONNECT|TRACE)( +)(\S+)( +)(HTTP/\d(?:\.\d)?)$"
)
_HTTP_STATUS_RE = re.compile(r"^(HTTP/\d(?:\.\d)?)( +)(\d{3})(.*)$")
_HTTP_HEADER_RE = re.compile(r"^([A-Za-z][A-Za-z0-9-]*)(:)(.*)$")


def infer_language(code: str) -> str:
    """Conservatively infer a language for an unlabeled fenced code block."""
    stripped = code.strip()
    if not stripped:
        return ""

    # 1. JSON: entire block or every non-empty line parses as a JSON object/array.
    if stripped[0] in "{[":
        try:
            json.loads(stripped)
            return "json"
        except ValueError:
            non_empty = [ln.strip() for ln in stripped.splitlines() if ln.strip()]
            if len(non_empty) >= 1 and all(ln[0] in "{[" for ln in non_empty):
                try:
                    for ln in non_empty:
                        json.loads(ln)
                    return "json"
                except ValueError:
                    pass

    # 2. TOML: contains a [section] header or spaced `key = value`, and parses as TOML.
    raw_lines = code.splitlines()
    code_lines = [ln for ln in raw_lines if ln.strip() and not ln.lstrip().startswith("#")]
    if code_lines and any(
        _TOML_SECTION_LINE_RE.match(ln) or _TOML_SPACED_KV_RE.match(ln)
        for ln in code_lines
    ):
        try:
            parsed = tomllib.loads(code)
            if isinstance(parsed, dict) and parsed:
                return "toml"
        except tomllib.TOMLDecodeError:
            pass

    # 3. Shell: shebang or every logical non-comment line is shell-shaped.
    if _SH_SHEBANG_RE.match(raw_lines[0]):
        return "sh"

    logical: list[str] = []
    buf = ""
    for ln in raw_lines:
        if buf:
            buf += " " + ln.strip()
        else:
            if not ln.strip() or ln.lstrip().startswith("#"):
                continue
            buf = ln
        if buf.rstrip().endswith("\\"):
            buf = buf.rstrip()[:-1]
        else:
            logical.append(buf)
            buf = ""
    if buf:
        logical.append(buf)

    if logical and all(_is_shell_line(ln) for ln in logical):
        return "sh"

    return ""


def _is_shell_line(line: str) -> bool:
    if line.startswith((" ", "\t")):
        return False
    if line.startswith("$ ") and len(line) > 2:
        return True
    if _SH_ENV_PREFIX_RE.match(line):
        return True
    m = _SH_FIRST_WORD_RE.match(line)
    if m and m.group(1) in SH_INFER_COMMANDS:
        return True
    return False


def _tokenize_json(code: str) -> list[tuple[str | None, str]]:
    tokens: list[tuple[str | None, str]] = []
    i = 0
    n = len(code)
    while i < n:
        ch = code[i]
        if ch == '"':
            m = _JSON_STRING_RE.match(code, i)
            if m:
                end = m.end()
                j = end
                while j < n and code[j] in " \t\r\n":
                    j += 1
                cls = "hl-key" if (j < n and code[j] == ":") else "hl-string"
                tokens.append((cls, m.group(0)))
                i = end
                continue
        if ch in "{},[]:":
            tokens.append(("hl-punct", ch))
            i += 1
            continue
        if ch == "-" or ch.isdigit():
            m = _JSON_NUMBER_RE.match(code, i)
            if m and (i == 0 or not (code[i - 1].isalnum() or code[i - 1] == "_")):
                tokens.append(("hl-number", m.group(0)))
                i = m.end()
                continue
        if ch in "tfn":
            m = _JSON_KW_RE.match(code, i)
            if m and (i == 0 or not (code[i - 1].isalnum() or code[i - 1] == "_")):
                tokens.append(("hl-keyword", m.group(0)))
                i = m.end()
                continue
        tokens.append((None, ch))
        i += 1
    return tokens


def _scan_quoted(code: str, start: int, quote: str, escapes: bool) -> int:
    """Return index right after closing quote (or end of line/string if unclosed)."""
    n = len(code)
    qlen = len(quote)
    i = start + qlen
    multiline = qlen == 3
    while i < n:
        if escapes and code[i] == "\\" and i + 1 < n:
            i += 2
            continue
        if not multiline and code[i] == "\n":
            return i
        if code.startswith(quote, i):
            return i + qlen
        i += 1
    return n


def _tokenize_toml(code: str) -> list[tuple[str | None, str]]:
    tokens: list[tuple[str | None, str]] = []
    i = 0
    n = len(code)
    # Stack entries: ("table", expect_key) or ("array", False)
    stack: list[list[object]] = []
    at_line_start = True
    top_expect_key = True

    def expecting_key() -> bool:
        if stack:
            return bool(stack[-1][1])
        return top_expect_key

    def set_expect_key(val: bool) -> None:
        nonlocal top_expect_key
        if stack:
            if stack[-1][0] == "table":
                stack[-1][1] = val
        else:
            top_expect_key = val

    while i < n:
        ch = code[i]

        if ch == "\n":
            tokens.append((None, "\n"))
            i += 1
            at_line_start = True
            if not stack:
                top_expect_key = True
            continue

        if ch in " \t":
            j = i
            while j < n and code[j] in " \t":
                j += 1
            tokens.append((None, code[i:j]))
            i = j
            continue

        if ch == "#":
            end = code.find("\n", i)
            if end == -1:
                end = n
            tokens.append(("hl-comment", code[i:end]))
            i = end
            at_line_start = False
            continue

        # Table / array-of-tables header at start of a top-level line.
        if at_line_start and not stack and ch == "[":
            is_arr = code.startswith("[[", i)
            close_seq = "]]" if is_arr else "]"
            j = i + (2 if is_arr else 1)
            while j < n and code[j] != "\n":
                if code[j] == '"':
                    j = _scan_quoted(code, j, '"', escapes=True)
                    continue
                if code[j] == "'":
                    j = _scan_quoted(code, j, "'", escapes=False)
                    continue
                if code.startswith(close_seq, j):
                    j += len(close_seq)
                    break
                j += 1
            tokens.append(("hl-section", code[i:j]))
            i = j
            at_line_start = False
            top_expect_key = False
            continue

        at_line_start = False

        if ch == "=":
            tokens.append(("hl-punct", "="))
            set_expect_key(False)
            i += 1
            continue

        if ch == "{":
            tokens.append(("hl-punct", "{"))
            stack.append(["table", True])
            i += 1
            continue

        if ch == "}":
            tokens.append(("hl-punct", "}"))
            if stack and stack[-1][0] == "table":
                stack.pop()
            i += 1
            continue

        if ch == "[":
            tokens.append(("hl-punct", "["))
            stack.append(["array", False])
            i += 1
            continue

        if ch == "]":
            tokens.append(("hl-punct", "]"))
            if stack and stack[-1][0] == "array":
                stack.pop()
            i += 1
            continue

        if ch == ",":
            tokens.append(("hl-punct", ","))
            if stack and stack[-1][0] == "table":
                stack[-1][1] = True
            i += 1
            continue

        if ch == ".":
            tokens.append(("hl-punct", "."))
            i += 1
            continue

        if expecting_key():
            if ch in ('"', "'"):
                end = _scan_quoted(code, i, ch, escapes=(ch == '"'))
                tokens.append(("hl-key", code[i:end]))
                i = end
                continue
            m = _TOML_BARE_KEY_RE.match(code, i)
            if m:
                tokens.append(("hl-key", m.group(0)))
                i = m.end()
                continue
        else:
            if code.startswith('"""', i) or code.startswith("'''", i):
                q = code[i : i + 3]
                end = _scan_quoted(code, i, q, escapes=(q == '"""'))
                tokens.append(("hl-string", code[i:end]))
                i = end
                continue
            if ch in ('"', "'"):
                end = _scan_quoted(code, i, ch, escapes=(ch == '"'))
                tokens.append(("hl-string", code[i:end]))
                i = end
                continue
            if code.startswith("true", i) and (i + 4 == n or not (code[i + 4].isalnum() or code[i + 4] in "_-")):
                tokens.append(("hl-keyword", "true"))
                i += 4
                continue
            if code.startswith("false", i) and (i + 5 == n or not (code[i + 5].isalnum() or code[i + 5] in "_-")):
                tokens.append(("hl-keyword", "false"))
                i += 5
                continue
            m = _TOML_DATETIME_RE.match(code, i)
            if m:
                tokens.append(("hl-number", m.group(0)))
                i = m.end()
                continue
            m = _TOML_NUMBER_RE.match(code, i)
            if m and m.group(0):
                tokens.append(("hl-number", m.group(0)))
                i = m.end()
                continue

        tokens.append((None, ch))
        i += 1
    return tokens


def _emit_sh_interpolated(text: str, tokens: list[tuple[str | None, str]]) -> None:
    """Emit double-quoted / unquoted-heredoc shell text with $VAR highlights."""
    i = 0
    n = len(text)
    buf: list[str] = []
    while i < n:
        if text[i] == "\\" and i + 1 < n:
            buf.append(text[i : i + 2])
            i += 2
            continue
        if text[i] == "$":
            m = _SH_VAR_RE.match(text, i)
            if m:
                if buf:
                    tokens.append(("hl-string", "".join(buf)))
                    buf = []
                tokens.append(("hl-var", m.group(0)))
                i = m.end()
                continue
        buf.append(text[i])
        i += 1
    if buf:
        tokens.append(("hl-string", "".join(buf)))


def _tokenize_sh(code: str) -> list[tuple[str | None, str]]:
    tokens: list[tuple[str | None, str]] = []
    i = 0
    n = len(code)
    at_line_start = True
    cmd_pos = True
    in_assign_val = False
    pending_heredocs: list[tuple[str, bool, bool]] = []

    while i < n:
        ch = code[i]

        # Newline (and consume any queued heredoc bodies).
        if ch == "\n":
            tokens.append((None, "\n"))
            i += 1
            at_line_start = True
            cmd_pos = True
            in_assign_val = False
            while pending_heredocs and i < n:
                delim, strip_tabs, quoted = pending_heredocs.pop(0)
                while i < n:
                    nl = code.find("\n", i)
                    line_end = n if nl == -1 else nl
                    raw_line = code[i:line_end]
                    candidate = raw_line.lstrip("\t") if strip_tabs else raw_line
                    if candidate == delim:
                        tokens.append(("hl-punct", raw_line))
                        i = line_end
                        if i < n and code[i] == "\n":
                            tokens.append((None, "\n"))
                            i += 1
                        break
                    if quoted:
                        tokens.append(("hl-string", raw_line))
                    else:
                        _emit_sh_interpolated(raw_line, tokens)
                    i = line_end
                    if i < n and code[i] == "\n":
                        tokens.append((None, "\n"))
                        i += 1
            continue

        # Backslash line continuation.
        if ch == "\\" and i + 1 < n and code[i + 1] == "\n":
            tokens.append(("hl-punct", "\\"))
            tokens.append((None, "\n"))
            i += 2
            at_line_start = True
            if in_assign_val:
                in_assign_val = False
                cmd_pos = True
            continue

        if ch in " \t":
            j = i
            while j < n and code[j] in " \t":
                j += 1
            tokens.append((None, code[i:j]))
            i = j
            if in_assign_val:
                in_assign_val = False
                cmd_pos = True
            continue

        # Shebang on line 1.
        if i == 0 and code.startswith("#!"):
            end = code.find("\n", i)
            if end == -1:
                end = n
            tokens.append(("hl-comment", code[i:end]))
            i = end
            at_line_start = False
            cmd_pos = False
            continue

        # Console `$ ` prompt at line start.
        if at_line_start and code.startswith("$ ", i):
            tokens.append(("hl-punct", "$"))
            tokens.append((None, " "))
            i += 2
            at_line_start = False
            cmd_pos = True
            continue

        at_line_start = False

        # Comment: `#` at token boundary.
        if ch == "#" and (i == 0 or code[i - 1] in " \t\n;|&()"):
            end = code.find("\n", i)
            if end == -1:
                end = n
            tokens.append(("hl-comment", code[i:end]))
            i = end
            continue

        # Heredoc operator <<EOF / <<-EOF / <<'EOF' / <<"EOF".
        if code.startswith("<<", i):
            hm = _SH_HEREDOC_RE.match(code, i)
            if hm:
                op, sp, dq, sq, bs, bare = hm.groups()
                tokens.append(("hl-punct", op))
                if sp:
                    tokens.append((None, sp))
                delim_raw = code[hm.start(2) + len(sp) : hm.end()]
                if dq is not None:
                    delim, is_quoted = dq, True
                    tokens.append(("hl-string", delim_raw))
                elif sq is not None:
                    delim, is_quoted = sq, True
                    tokens.append(("hl-string", delim_raw))
                else:
                    delim, is_quoted = bare, bool(bs)
                    tokens.append(("hl-punct", delim_raw))
                pending_heredocs.append((delim, op == "<<-", is_quoted))
                i = hm.end()
                continue

        # Single-quoted string (no escapes).
        if ch == "'":
            end = code.find("'", i + 1)
            end = n if end == -1 else end + 1
            tokens.append(("hl-string", code[i:end]))
            i = end
            if not in_assign_val:
                cmd_pos = False
            continue

        # Double-quoted string (with $VAR interpolation).
        if ch == '"':
            j = i + 1
            while j < n:
                if code[j] == "\\" and j + 1 < n:
                    j += 2
                    continue
                if code[j] == '"':
                    j += 1
                    break
                j += 1
            _emit_sh_interpolated(code[i:j], tokens)
            i = j
            if not in_assign_val:
                cmd_pos = False
            continue

        # Command substitution $( ... )
        if code.startswith("$(", i):
            tokens.append(("hl-punct", "$("))
            i += 2
            cmd_pos = True
            continue

        # Variable expansion $VAR / ${VAR} / $@ / $!
        if ch == "$":
            vm = _SH_VAR_RE.match(code, i)
            if vm:
                tokens.append(("hl-var", vm.group(0)))
                i = vm.end()
                if not in_assign_val:
                    cmd_pos = False
                continue

        # Operators & redirections.
        om = _SH_OP_RE.match(code, i)
        if om:
            op_txt = om.group(0)
            tokens.append(("hl-punct", op_txt))
            i = om.end()
            in_assign_val = False
            if op_txt in (";", "&&", "||", "|", "(", "{", "&"):
                cmd_pos = True
            continue

        # Variable assignment at command position: NAME=value or NAME+=value.
        if cmd_pos:
            am = _SH_ASSIGN_RE.match(code, i)
            if am:
                tokens.append(("hl-var", am.group(1)))
                tokens.append(("hl-punct", am.group(2)))
                i = am.end()
                cmd_pos = False
                in_assign_val = True
                continue

        # Standalone integer literal (preceded by whitespace or `=`, followed by boundary).
        if ch.isdigit() and (i == 0 or code[i - 1] in " \t\n="):
            j = i
            while j < n and code[j].isdigit():
                j += 1
            if j == n or code[j] in " \t\n;|&)}":
                tokens.append(("hl-number", code[i:j]))
                i = j
                if not in_assign_val:
                    cmd_pos = False
                continue

        # Keyword check at word boundary.
        if (ch.isalpha() or ch == "_") and (i == 0 or code[i - 1] in " \t\n;|&({"):
            j = i
            while j < n and (code[j].isalnum() or code[j] in "_-/"):
                j += 1
            word = code[i:j]
            if word in SH_KEYWORDS and (j == n or code[j] in " \t\n;|&)}"):
                tokens.append(("hl-keyword", word))
                i = j
                cmd_pos = word in SH_CMD_POS_KEYWORDS
                continue

        # Plain run (up to next delimiter).
        j = i + 1
        while j < n and code[j] not in " \t\n'\"$#;|&><(){}\\":
            j += 1
        tokens.append((None, code[i:j]))
        i = j
        if not in_assign_val:
            cmd_pos = False

    return tokens


def _tokenize_python(code: str) -> list[tuple[str | None, str]]:
    tokens: list[tuple[str | None, str]] = []
    i = 0
    n = len(code)
    at_line_start = True

    while i < n:
        ch = code[i]
        if ch == "\n":
            tokens.append((None, "\n"))
            i += 1
            at_line_start = True
            continue
        if ch in " \t":
            j = i
            while j < n and code[j] in " \t":
                j += 1
            tokens.append((None, code[i:j]))
            i = j
            continue
        if ch == "#":
            end = code.find("\n", i)
            if end == -1:
                end = n
            tokens.append(("hl-comment", code[i:end]))
            i = end
            at_line_start = False
            continue
        if at_line_start and ch == "@":
            m = _PY_DECORATOR_RE.match(code, i)
            if m:
                tokens.append(("hl-section", m.group(0)))
                i = m.end()
                at_line_start = False
                continue

        at_line_start = False

        # Strings (including prefixed and triple-quoted).
        sm = _PY_STR_PREFIX_RE.match(code, i)
        if sm and (i == 0 or not (code[i - 1].isalnum() or code[i - 1] == "_")):
            prefix, quote = sm.group(1), sm.group(2)
            end = _scan_quoted(code, i + len(prefix), quote, escapes=True)
            tokens.append(("hl-string", code[i:end]))
            i = end
            continue

        # Numbers.
        if (ch.isdigit() or (ch == "." and i + 1 < n and code[i + 1].isdigit())) and (
            i == 0 or not (code[i - 1].isalnum() or code[i - 1] == "_")
        ):
            nm = _PY_NUMBER_RE.match(code, i)
            if nm:
                tokens.append(("hl-number", nm.group(0)))
                i = nm.end()
                continue

        # Identifiers / keywords.
        if ch.isalpha() or ch == "_":
            j = i + 1
            while j < n and (code[j].isalnum() or code[j] == "_"):
                j += 1
            word = code[i:j]
            cls = "hl-keyword" if word in PY_KEYWORDS else None
            tokens.append((cls, word))
            i = j
            continue

        # Operators / punctuation.
        om = _PY_OP_RE.match(code, i)
        if om:
            tokens.append(("hl-punct", om.group(0)))
            i = om.end()
            continue

        tokens.append((None, ch))
        i += 1
    return tokens


def _tokenize_rust(code: str) -> list[tuple[str | None, str]]:
    tokens: list[tuple[str | None, str]] = []
    i = 0
    n = len(code)

    while i < n:
        ch = code[i]

        # Line comment (//, ///, //!).
        if code.startswith("//", i):
            end = code.find("\n", i)
            if end == -1:
                end = n
            tokens.append(("hl-comment", code[i:end]))
            i = end
            continue

        # Nested block comment /* ... */.
        if code.startswith("/*", i):
            depth = 1
            j = i + 2
            while j < n and depth > 0:
                if code.startswith("/*", j):
                    depth += 1
                    j += 2
                elif code.startswith("*/", j):
                    depth -= 1
                    j += 2
                else:
                    j += 1
            tokens.append(("hl-comment", code[i:j]))
            i = j
            continue

        # Attribute #[...] or #![...].
        if code.startswith("#[", i) or code.startswith("#![", i):
            j = i + (3 if code.startswith("#![", i) else 2)
            depth = 1
            while j < n and depth > 0:
                if code[j] == '"':
                    j = _scan_quoted(code, j, '"', escapes=True)
                    continue
                if code[j] == "[":
                    depth += 1
                elif code[j] == "]":
                    depth -= 1
                j += 1
            tokens.append(("hl-section", code[i:j]))
            i = j
            continue

        # Raw string r#"..."#.
        rm = _RUST_RAW_STR_RE.match(code, i)
        if rm and (i == 0 or not (code[i - 1].isalnum() or code[i - 1] == "_")):
            closing = '"' + rm.group(1)
            end_pos = code.find(closing, rm.end())
            end = n if end_pos == -1 else end_pos + len(closing)
            tokens.append(("hl-string", code[i:end]))
            i = end
            continue

        # String / byte string.
        if ch == '"' or (ch == "b" and i + 1 < n and code[i + 1] == '"' and (i == 0 or not (code[i - 1].isalnum() or code[i - 1] == "_"))):
            sm = _RUST_STR_RE.match(code, i)
            if sm:
                tokens.append(("hl-string", sm.group(0)))
                i = sm.end()
                continue

        # Char literal vs lifetime.
        if ch == "'" or (ch == "b" and i + 1 < n and code[i + 1] == "'" and (i == 0 or not (code[i - 1].isalnum() or code[i - 1] == "_"))):
            cm = _RUST_CHAR_RE.match(code, i)
            if cm:
                tokens.append(("hl-string", cm.group(0)))
                i = cm.end()
                continue
            if ch == "'":
                lm = _RUST_LIFETIME_RE.match(code, i)
                if lm:
                    tokens.append(("hl-var", lm.group(0)))
                    i = lm.end()
                    continue

        # Numbers.
        if ch.isdigit() and (i == 0 or not (code[i - 1].isalnum() or code[i - 1] == "_")):
            nm = _RUST_NUMBER_RE.match(code, i)
            if nm:
                tokens.append(("hl-number", nm.group(0)))
                i = nm.end()
                continue

        # Identifiers / keywords / types.
        if ch.isalpha() or ch == "_":
            j = i + 1
            while j < n and (code[j].isalnum() or code[j] == "_"):
                j += 1
            word = code[i:j]
            if word in RUST_KEYWORDS:
                cls: str | None = "hl-keyword"
            elif word in RUST_PRIM_TYPES or (word[0].isupper() and any(c.islower() for c in word)):
                cls = "hl-key"
            else:
                cls = None
            tokens.append((cls, word))
            i = j
            continue

        # Operators / punctuation.
        om = _RUST_OP_RE.match(code, i)
        if om:
            tokens.append(("hl-punct", om.group(0)))
            i = om.end()
            continue

        tokens.append((None, ch))
        i += 1
    return tokens


def _tokenize_http(code: str) -> list[tuple[str | None, str]]:
    tokens: list[tuple[str | None, str]] = []
    lines = code.splitlines(keepends=True)
    in_headers = False
    i = 0
    n = len(lines)

    while i < n:
        raw_line = lines[i]
        if raw_line.endswith("\n"):
            line, nl = raw_line[:-1], "\n"
        else:
            line, nl = raw_line, ""

        if not line.strip():
            tokens.append((None, raw_line))
            in_headers = False
            i += 1
            continue

        rm = _HTTP_REQ_RE.match(line)
        if rm:
            tokens.append(("hl-keyword", rm.group(1)))
            tokens.append((None, rm.group(2) + rm.group(3) + rm.group(4)))
            tokens.append(("hl-keyword", rm.group(5)))
            if nl:
                tokens.append((None, nl))
            in_headers = True
            i += 1
            continue

        sm = _HTTP_STATUS_RE.match(line)
        if sm:
            tokens.append(("hl-keyword", sm.group(1)))
            tokens.append((None, sm.group(2)))
            tokens.append(("hl-number", sm.group(3)))
            if sm.group(4):
                tokens.append((None, sm.group(4)))
            if nl:
                tokens.append((None, nl))
            in_headers = True
            i += 1
            continue

        if in_headers:
            hm = _HTTP_HEADER_RE.match(line)
            if hm:
                tokens.append(("hl-key", hm.group(1)))
                tokens.append(("hl-punct", hm.group(2)))
                if hm.group(3):
                    tokens.append((None, hm.group(3)))
                if nl:
                    tokens.append((None, nl))
                i += 1
                continue
            in_headers = False

        # JSON body block (either after blank line or immediately after status line).
        if line.lstrip().startswith(("{", "[")):
            body_lines: list[str] = [raw_line]
            i += 1
            while i < n:
                nxt = lines[i]
                nxt_stripped = nxt.rstrip("\n")
                if not nxt_stripped.strip() or _HTTP_REQ_RE.match(nxt_stripped) or _HTTP_STATUS_RE.match(nxt_stripped):
                    break
                body_lines.append(nxt)
                i += 1
            tokens.extend(_tokenize_json("".join(body_lines)))
            continue

        tokens.append((None, raw_line))
        i += 1

    return tokens


_TOKENIZERS: dict[str, Callable[[str], list[tuple[str | None, str]]]] = {
    "json": _tokenize_json,
    "toml": _tokenize_toml,
    "sh": _tokenize_sh,
    "python": _tokenize_python,
    "rust": _tokenize_rust,
    "http": _tokenize_http,
}


def _render_tokens(tokens: list[tuple[str | None, str]]) -> str:
    parts: list[str] = []
    plain_buf: list[str] = []
    for cls, text in tokens:
        if not text:
            continue
        if cls is None:
            plain_buf.append(text)
        else:
            if plain_buf:
                parts.append(escape_text("".join(plain_buf)))
                plain_buf = []
            parts.append(f'<span class="{cls}">{escape_text(text)}</span>')
    if plain_buf:
        parts.append(escape_text("".join(plain_buf)))
    return "".join(parts)


def highlight_code(raw_code: str, lang: str) -> str:
    """Highlight raw source text and HTML-escape every token."""
    canonical = LANG_ALIASES.get(lang.lower(), "")
    tokenizer = _TOKENIZERS.get(canonical)
    if tokenizer is None:
        return escape_text(raw_code)
    return _render_tokens(tokenizer(raw_code))


def strip_markdown_inline(text: str) -> str:
    """Extract plain visible text from Markdown inline syntax for heading IDs and TOC."""
    out: list[str] = []
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if ch == "\\" and i + 1 < n and text[i + 1] in ESCAPABLE_PUNCT:
            out.append(text[i + 1])
            i += 2
            continue
        if ch == "`":
            ticks = 1
            while i + ticks < n and text[i + ticks] == "`":
                ticks += 1
            end = text.find("`" * ticks, i + ticks)
            if end != -1:
                inner = text[i + ticks : end]
                if len(inner) >= 2 and inner[0] == " " and inner[-1] == " " and inner.strip():
                    inner = inner[1:-1]
                out.append(inner)
                i = end + ticks
                continue
        if ch == "<":
            m = re.match(r"</?[A-Za-z][A-Za-z0-9-]*\b[^>]*>", text[i:])
            if m:
                i += len(m.group(0))
                continue
        if ch == "[":
            parsed = _parse_link_or_image(text, i, is_image=False)
            if parsed is not None:
                label, _, _, next_i = parsed
                out.append(strip_markdown_inline(label))
                i = next_i
                continue
        if ch in ("*", "~"):
            i += 1
            continue
        if ch == "_":
            prev_word = i > 0 and text[i - 1].isalnum()
            next_word = i + 1 < n and text[i + 1].isalnum()
            if prev_word and next_word:
                out.append("_")
            i += 1
            continue
        out.append(ch)
        i += 1
    return "".join(out).strip()


def slugify_heading(text: str, used: dict[str, int]) -> str:
    plain = strip_markdown_inline(text).lower()
    cleaned: list[str] = []
    for ch in plain:
        if ch.isalnum() or ch == "-":
            cleaned.append(ch)
        elif ch.isspace():
            cleaned.append("-")
    base = re.sub(r"-{2,}", "-", "".join(cleaned)).strip("-")
    if not base:
        base = "section"
    count = used.get(base, 0)
    used[base] = count + 1
    if count == 0:
        return base
    return f"{base}-{count}"


def slice_markdown(
    text: str,
    start_heading: str | None = None,
    end_heading: str | None = None,
) -> str:
    """Slice a Markdown document by ATX heading plain text (inclusive start, exclusive end)."""
    if start_heading is None and end_heading is None:
        return text
    lines = text.splitlines()
    start_idx = 0 if start_heading is None else None
    end_idx = len(lines)
    in_fence = False
    fence_char = ""
    fence_len = 0

    for idx, line in enumerate(lines):
        if not in_fence:
            fm = FENCE_RE.match(line)
            if fm:
                in_fence = True
                fence_char = fm.group(2)[0]
                fence_len = len(fm.group(2))
                continue
        else:
            stripped = line.lstrip(" ")
            if (
                len(line) - len(stripped) <= 3
                and stripped.startswith(fence_char * fence_len)
                and set(stripped.strip()) == {fence_char}
            ):
                in_fence = False
            continue

        hm = ATX_RE.match(line)
        if hm:
            heading_plain = strip_markdown_inline(hm.group(2) or "")
            if start_idx is None and heading_plain == start_heading:
                start_idx = idx
            elif start_idx is not None and end_heading is not None and heading_plain == end_heading:
                end_idx = idx
                break

    if start_idx is None:
        raise ValueError(f"start_heading not found: {start_heading!r}")
    if end_heading is not None and end_idx == len(lines):
        raise ValueError(f"end_heading not found: {end_heading!r}")
    return "\n".join(lines[start_idx:end_idx]).strip() + "\n"


def ensure_h1(md_text: str, title: str, h1: str | None = None) -> str:
    """Make the document start with an H1.

    With `h1` set (nav.toml's site title), the document's own first H1 is
    replaced by it. Without it, an existing H1 is kept as written and a
    missing one is prepended from `title`.
    """
    lines = md_text.splitlines()
    for idx, line in enumerate(lines):
        if not line.strip():
            continue
        hm = ATX_RE.match(line)
        if hm and len(hm.group(1)) == 1:
            if h1 is not None:
                lines[idx] = f"# {h1}"
                joined = "\n".join(lines)
                if md_text.endswith("\n") and not joined.endswith("\n"):
                    joined += "\n"
                return joined
            return md_text
        break
    return f"# {h1 if h1 is not None else title}\n\n{md_text}"


def _parse_link_or_image(
    text: str,
    start: int,
    is_image: bool,
) -> tuple[str, str, str | None, int] | None:
    n = len(text)
    pos = start + (2 if is_image else 1)
    if pos > n or text[pos - 1] != "[":
        return None

    # Find matching closing ']', skipping code spans and backslash escapes.
    depth = 1
    i = pos
    while i < n and depth > 0:
        ch = text[i]
        if ch == "\\" and i + 1 < n:
            i += 2
            continue
        if ch == "`":
            ticks = 1
            while i + ticks < n and text[i + ticks] == "`":
                ticks += 1
            end_bt = text.find("`" * ticks, i + ticks)
            if end_bt != -1:
                i = end_bt + ticks
                continue
        if ch == "[":
            depth += 1
        elif ch == "]":
            depth -= 1
            if depth == 0:
                break
        i += 1
    if depth != 0:
        return None

    label = text[pos:i]
    j = i + 1
    if j >= n or text[j] != "(":
        return None
    j += 1

    while j < n and text[j] in " \t\n":
        j += 1
    if j >= n:
        return None

    if text[j] == "<":
        end_ang = text.find(">", j + 1)
        if end_ang == -1 or "\n" in text[j:end_ang]:
            return None
        url = text[j + 1 : end_ang]
        j = end_ang + 1
    else:
        url_start = j
        paren_depth = 0
        while j < n:
            ch = text[j]
            if ch == "\\" and j + 1 < n and text[j + 1] in ESCAPABLE_PUNCT:
                j += 2
                continue
            if ch in " \t\n":
                break
            if ch == "(":
                paren_depth += 1
            elif ch == ")":
                if paren_depth == 0:
                    break
                paren_depth -= 1
            j += 1
        url = _unescape_punct(text[url_start:j])

    while j < n and text[j] in " \t\n":
        j += 1

    title: str | None = None
    if j < n and text[j] in ('"', "'"):
        q = text[j]
        j += 1
        t_chars: list[str] = []
        while j < n and text[j] != q:
            if text[j] == "\\" and j + 1 < n and text[j + 1] in ESCAPABLE_PUNCT:
                t_chars.append(text[j + 1])
                j += 2
                continue
            t_chars.append(text[j])
            j += 1
        if j >= n or text[j] != q:
            return None
        title = "".join(t_chars)
        j += 1
        while j < n and text[j] in " \t\n":
            j += 1

    if j >= n or text[j] != ")":
        return None
    return (label, url, title, j + 1)


def _unescape_punct(text: str) -> str:
    out: list[str] = []
    i = 0
    n = len(text)
    while i < n:
        if text[i] == "\\" and i + 1 < n and text[i + 1] in ESCAPABLE_PUNCT:
            out.append(text[i + 1])
            i += 2
        else:
            out.append(text[i])
            i += 1
    return "".join(out)


def _match_inline_html(text: str, start: int) -> int | None:
    if text.startswith("<!--", start):
        end = text.find("-->", start + 4)
        return end + 3 if end != -1 else None
    m = re.match(
        r"""<(/?)([A-Za-z][A-Za-z0-9]*)(?:\s+(?:[A-Za-z_:][A-Za-z0-9_.:-]*(?:\s*=\s*(?:"[^"]*"|'[^']*'|[^\s"'=<>`]+))?\s*)*)?(/?)>""",
        text[start:],
    )
    if not m:
        return None
    tag = m.group(2).lower()
    if tag not in INLINE_HTML_TAGS:
        return None
    return start + len(m.group(0))


@dataclasses.dataclass
class _Delim:
    char: str
    count: int
    orig_count: int
    can_open: bool
    can_close: bool
    token_idx: int


def _is_punct(ch: str) -> bool:
    return bool(ch) and not ch.isspace() and not ch.isalnum()


def _classify_delim(char: str, count: int, before: str, after: str) -> tuple[bool, bool]:
    b_ws = (not before) or before.isspace()
    a_ws = (not after) or after.isspace()
    b_p = _is_punct(before)
    a_p = _is_punct(after)
    left = (not a_ws) and ((not a_p) or b_ws or b_p)
    right = (not b_ws) and ((not b_p) or a_ws or a_p)
    if char == "*":
        return left, right
    if char == "_":
        return (
            left and ((not right) or b_p),
            right and ((not left) or a_p),
        )
    if char == "~":
        return (count == 2 and left), (count == 2 and right)
    return False, False


def render_inline(
    text: str,
    rewrite_link: Callable[[str], str] | None = None,
) -> str:
    # Tokenize into HTML/text chunks and delimiter runs, then resolve emphasis/strikethrough
    # with a CommonMark-style delimiter stack.
    tokens: list[str] = []
    delims: list[_Delim] = []
    # Track the logical boundary character of the previous token for flanking checks.
    prev_char = " "
    i = 0
    n = len(text)

    while i < n:
        ch = text[i]

        # Backslash escape or backslash hard line break.
        if ch == "\\" and i + 1 < n:
            nxt = text[i + 1]
            if nxt == "\n":
                tokens.append("<br>\n")
                prev_char = " "
                i += 2
                continue
            if nxt in ESCAPABLE_PUNCT:
                tokens.append(escape_text(nxt))
                prev_char = nxt
                i += 2
                continue

        # Hard line break via two+ trailing spaces before newline.
        if ch == " ":
            sp_end = i
            while sp_end < n and text[sp_end] == " ":
                sp_end += 1
            if sp_end - i >= 2 and sp_end < n and text[sp_end] == "\n":
                tokens.append("<br>\n")
                prev_char = " "
                i = sp_end + 1
                continue

        # Inline code span (1+ backticks).
        if ch == "`":
            ticks = 1
            while i + ticks < n and text[i + ticks] == "`":
                ticks += 1
            search = i + ticks
            found = -1
            while search < n:
                cand = text.find("`" * ticks, search)
                if cand == -1:
                    break
                before_ok = cand == 0 or text[cand - 1] != "`"
                after_ok = cand + ticks == n or text[cand + ticks] != "`"
                if before_ok and after_ok:
                    found = cand
                    break
                search = cand + 1
            if found != -1:
                inner = text[i + ticks : found].replace("\n", " ")
                if len(inner) >= 2 and inner[0] == " " and inner[-1] == " " and inner.strip():
                    inner = inner[1:-1]
                tokens.append(f"<code>{escape_text(inner)}</code>")
                prev_char = "x"
                i = found + ticks
                continue
            tokens.append("`" * ticks)
            prev_char = "`"
            i += ticks
            continue

        # Autolink <https://...> or inline HTML / comment.
        if ch == "<":
            auto_m = re.match(r"<(https?://[^\s<>]+)>", text[i:])
            if auto_m:
                raw_url = auto_m.group(1)
                href = rewrite_link(raw_url) if rewrite_link else raw_url
                tokens.append(f'<a href="{escape_attr(href)}">{escape_text(raw_url)}</a>')
                prev_char = "x"
                i += len(auto_m.group(0))
                continue
            html_end = _match_inline_html(text, i)
            if html_end is not None:
                tokens.append(text[i:html_end])
                prev_char = "x"
                i = html_end
                continue
            tokens.append("&lt;")
            prev_char = "<"
            i += 1
            continue

        # Image ![alt](url)
        if ch == "!" and i + 1 < n and text[i + 1] == "[":
            parsed = _parse_link_or_image(text, i, is_image=True)
            if parsed is not None:
                alt, url, title, next_i = parsed
                src = rewrite_link(url) if rewrite_link else url
                title_attr = f' title="{escape_attr(title)}"' if title is not None else ""
                tokens.append(
                    f'<img src="{escape_attr(src)}" alt="{escape_attr(strip_markdown_inline(alt))}"{title_attr}>'
                )
                prev_char = "x"
                i = next_i
                continue

        # Link [label](url)
        if ch == "[":
            parsed = _parse_link_or_image(text, i, is_image=False)
            if parsed is not None:
                label, url, title, next_i = parsed
                href = rewrite_link(url) if rewrite_link else url
                title_attr = f' title="{escape_attr(title)}"' if title is not None else ""
                inner_html = render_inline(label, rewrite_link)
                tokens.append(f'<a href="{escape_attr(href)}"{title_attr}>{inner_html}</a>')
                prev_char = "x"
                i = next_i
                continue

        # Delimiter runs: *, _, ~
        if ch in ("*", "_", "~"):
            run_end = i
            while run_end < n and text[run_end] == ch:
                run_end += 1
            count = run_end - i
            after_char = text[run_end] if run_end < n else " "
            # A code span or link right after a delimiter acts as a non-punctuation word char.
            if after_char in ("`", "["):
                after_char = "x"
            can_open, can_close = _classify_delim(ch, count, prev_char, after_char)
            if can_open or can_close:
                tok_idx = len(tokens)
                tokens.append(ch * count)
                delims.append(_Delim(ch, count, count, can_open, can_close, tok_idx))
            else:
                tokens.append(ch * count)
            prev_char = ch
            i = run_end
            continue

        # Default plain character (HTML-escaped).
        tokens.append(escape_text(ch))
        prev_char = ch
        i += 1

    # Resolve delimiter pairs.
    open_wraps: dict[int, list[str]] = {}
    close_wraps: dict[int, list[str]] = {}

    d_idx = 0
    while d_idx < len(delims):
        closer = delims[d_idx]
        if not closer.can_close or closer.count == 0:
            d_idx += 1
            continue

        # Search backwards for a matching opener.
        match_idx = -1
        for o_idx in range(d_idx - 1, -1, -1):
            opener = delims[o_idx]
            if opener.count == 0 or not opener.can_open or opener.char != closer.char:
                continue
            if closer.char == "~":
                if opener.count == 2 and closer.count == 2:
                    match_idx = o_idx
                    break
                continue
            # CommonMark rule of 3 for interior flanking runs.
            if (opener.can_close or closer.can_open) and closer.orig_count % 3 != 0:
                if (opener.orig_count + closer.orig_count) % 3 == 0:
                    continue
            match_idx = o_idx
            break

        if match_idx == -1:
            d_idx += 1
            continue

        opener = delims[match_idx]
        if closer.char == "~":
            use = 2
            tag = "del"
        elif opener.count >= 2 and closer.count >= 2:
            use = 2
            tag = "strong"
        else:
            use = 1
            tag = "em"

        opener.count -= use
        closer.count -= use
        tokens[opener.token_idx] = opener.char * opener.count
        tokens[closer.token_idx] = closer.char * closer.count

        # Inner tags wrap closer to the content: opener gets appended, closer gets prepended.
        open_wraps.setdefault(opener.token_idx, []).append(f"<{tag}>")
        close_wraps.setdefault(closer.token_idx, []).insert(0, f"</{tag}>")

        # Disable any unmatched delimiters strictly between opener and closer.
        for mid in range(match_idx + 1, d_idx):
            delims[mid].can_open = False
            delims[mid].can_close = False

        if closer.count == 0:
            d_idx += 1

    parts: list[str] = []
    for idx, tok in enumerate(tokens):
        if idx in close_wraps:
            parts.extend(close_wraps[idx])
        parts.append(tok)
        if idx in open_wraps:
            parts.extend(open_wraps[idx])
    return "".join(parts)


def _split_table_row(line: str) -> list[str]:
    """Split a GFM table row on unescaped pipes outside inline code spans."""
    s = line.strip()
    if s.startswith("|"):
        s = s[1:]
    if s.endswith("|") and not s.endswith(r"\|"):
        s = s[:-1]

    cells: list[str] = []
    buf: list[str] = []
    i = 0
    n = len(s)
    while i < n:
        ch = s[i]
        if ch == "\\" and i + 1 < n and s[i + 1] == "|":
            buf.append("|")
            i += 2
            continue
        if ch == "`":
            ticks = 1
            while i + ticks < n and s[i + ticks] == "`":
                ticks += 1
            end = s.find("`" * ticks, i + ticks)
            if end != -1:
                buf.append(s[i : end + ticks])
                i = end + ticks
                continue
        if ch == "|":
            cells.append("".join(buf).strip())
            buf = []
            i += 1
            continue
        buf.append(ch)
        i += 1
    cells.append("".join(buf).strip())
    return cells


def _parse_table_alignments(sep_line: str) -> list[str | None]:
    raw_cells = _split_table_row(sep_line)
    aligns: list[str | None] = []
    for cell in raw_cells:
        c = cell.strip()
        left = c.startswith(":")
        right = c.endswith(":")
        if left and right:
            aligns.append("center")
        elif right:
            aligns.append("right")
        elif left:
            aligns.append("left")
        else:
            aligns.append(None)
    return aligns


def _is_table_start(lines: list[str], idx: int) -> bool:
    if idx + 1 >= len(lines):
        return False
    header = lines[idx]
    sep = lines[idx + 1]
    if "|" not in header:
        return False
    if not TABLE_SEP_RE.match(sep):
        return False
    return len(_split_table_row(header)) == len(_split_table_row(sep))


def _match_block_html_start(line: str) -> tuple[str, bool] | None:
    """Return (tag_name, is_comment) if line begins a raw block HTML construct."""
    stripped = line.lstrip(" ")
    if len(line) - len(stripped) > 3:
        return None
    if stripped.startswith("<!--"):
        return ("!--", True)
    # Standalone anchor line like <a id="gaps"></a>
    if re.match(r'^<a\s+id=["\'][^"\']+["\']\s*>\s*</a>\s*$', stripped, re.IGNORECASE):
        return ("a", False)
    m = re.match(r"^<([A-Za-z][A-Za-z0-9]*)(?:\s|>|/>|$)", stripped)
    if m and m.group(1).lower() in BLOCK_HTML_TAGS:
        return (m.group(1).lower(), False)
    return None


def _consume_block_html(lines: list[str], idx: int, tag: str, is_comment: bool) -> tuple[str, int]:
    if is_comment:
        chunk: list[str] = []
        while idx < len(lines):
            chunk.append(lines[idx])
            if "-->" in lines[idx]:
                idx += 1
                break
            idx += 1
        return ("\n".join(chunk), idx)

    if tag in ("hr", "a"):
        return (lines[idx], idx + 1)

    open_re = re.compile(rf"<{tag}\b(?![^>]*/>)", re.IGNORECASE)
    close_re = re.compile(rf"</{tag}\s*>", re.IGNORECASE)
    depth = 0
    chunk = []
    while idx < len(lines):
        ln = lines[idx]
        chunk.append(ln)
        depth += len(open_re.findall(ln))
        depth -= len(close_re.findall(ln))
        idx += 1
        if depth <= 0:
            break
    return ("\n".join(chunk), idx)


def _is_block_starter(lines: list[str], idx: int) -> bool:
    line = lines[idx]
    if not line.strip():
        return True
    if FENCE_RE.match(line):
        return True
    if ATX_RE.match(line):
        return True
    if HR_RE.match(line):
        return True
    if re.match(r"^[ \t]{0,3}>", line):
        return True
    if _match_block_html_start(line) is not None:
        return True
    if _is_table_start(lines, idx):
        return True
    if UL_RE.match(line) or OL_RE.match(line):
        return True
    return False


class MarkdownConverter:
    def __init__(
        self,
        rewrite_link: Callable[[str], str] | None = None,
    ) -> None:
        self.rewrite_link = rewrite_link
        self.used_ids: dict[str, int] = {}
        self.headings: list[tuple[int, str, str]] = []
        self.explicit_ids: set[str] = set()

    def convert(self, text: str) -> str:
        lines = text.replace("\r\n", "\n").replace("\r", "\n").split("\n")
        return self._render_blocks(lines, in_tight_list=False)

    def _render_blocks(self, lines: list[str], in_tight_list: bool = False) -> str:
        blocks: list[str] = []
        i = 0
        n = len(lines)

        while i < n:
            line = lines[i]
            if not line.strip():
                i += 1
                continue

            # Fenced code block.
            fm = FENCE_RE.match(line)
            if fm:
                fence_str = fm.group(2)
                fence_char = fence_str[0]
                fence_len = len(fence_str)
                info = fm.group(3).strip()
                lang = info.split()[0] if info else ""
                code_lines: list[str] = []
                i += 1
                while i < n:
                    cand = lines[i]
                    stripped = cand.lstrip(" ")
                    if (
                        len(cand) - len(stripped) <= 3
                        and stripped.startswith(fence_char * fence_len)
                        and set(stripped.strip()) == {fence_char}
                    ):
                        i += 1
                        break
                    code_lines.append(cand)
                    i += 1
                raw_code = "\n".join(code_lines)
                effective_lang = lang or infer_language(raw_code)
                code_body = highlight_code(raw_code, effective_lang)
                if code_lines:
                    code_body += "\n"
                cls = f' class="language-{escape_attr(effective_lang)}"' if effective_lang else ""
                blocks.append(f'<pre tabindex="0"><code{cls}>{code_body}</code></pre>')
                continue

            # ATX heading.
            hm = ATX_RE.match(line)
            if hm:
                level = len(hm.group(1))
                raw_heading = (hm.group(2) or "").strip()
                hid = slugify_heading(raw_heading, self.used_ids)
                plain_heading = strip_markdown_inline(raw_heading)
                self.headings.append((level, hid, plain_heading))
                rendered_heading = render_inline(raw_heading, self.rewrite_link)
                blocks.append(f'<h{level} id="{escape_attr(hid)}">{rendered_heading}</h{level}>')
                i += 1
                continue

            # Horizontal rule (check before unordered list so `---` isn't mistaken).
            if HR_RE.match(line):
                blocks.append("<hr>")
                i += 1
                continue

            # Block HTML / comments.
            bhtml = _match_block_html_start(line)
            if bhtml is not None:
                tag, is_comment = bhtml
                raw_html, i = _consume_block_html(lines, i, tag, is_comment)
                for found_id in HTML_ID_RE.findall(raw_html):
                    self.explicit_ids.add(found_id)
                blocks.append(raw_html)
                continue

            # Blockquote.
            if re.match(r"^[ \t]{0,3}>", line):
                bq_lines: list[str] = []
                while i < n:
                    ln = lines[i]
                    qm = re.match(r"^[ \t]{0,3}> ?(.*)$", ln)
                    if qm:
                        bq_lines.append(qm.group(1))
                        i += 1
                    elif ln.strip() and bq_lines and bq_lines[-1].strip() and not _is_block_starter(lines, i):
                        bq_lines.append(ln)
                        i += 1
                    else:
                        break
                inner = self._render_blocks(bq_lines, in_tight_list=False)
                blocks.append(f"<blockquote>\n{inner}\n</blockquote>")
                continue

            # GFM table.
            if _is_table_start(lines, i):
                headers = _split_table_row(lines[i])
                aligns = _parse_table_alignments(lines[i + 1])
                ncols = len(headers)
                i += 2
                rows: list[list[str]] = []
                while i < n and lines[i].strip() and "|" in lines[i]:
                    if FENCE_RE.match(lines[i]) or ATX_RE.match(lines[i]):
                        break
                    row_cells = _split_table_row(lines[i])
                    if len(row_cells) < ncols:
                        row_cells.extend([""] * (ncols - len(row_cells)))
                    elif len(row_cells) > ncols:
                        row_cells = row_cells[:ncols]
                    rows.append(row_cells)
                    i += 1

                t_parts = ['<div class="table-wrap" tabindex="0"><table>', "<thead><tr>"]
                for col_idx, cell in enumerate(headers):
                    al = aligns[col_idx] if col_idx < len(aligns) else None
                    style = f' style="text-align:{al}"' if al else ""
                    t_parts.append(f"<th{style}>{render_inline(cell, self.rewrite_link)}</th>")
                t_parts.append("</tr></thead>")
                if rows:
                    t_parts.append("<tbody>")
                    for row in rows:
                        t_parts.append("<tr>")
                        for col_idx, cell in enumerate(row):
                            al = aligns[col_idx] if col_idx < len(aligns) else None
                            style = f' style="text-align:{al}"' if al else ""
                            t_parts.append(f"<td{style}>{render_inline(cell, self.rewrite_link)}</td>")
                        t_parts.append("</tr>")
                    t_parts.append("</tbody>")
                t_parts.append("</table></div>")
                blocks.append("".join(t_parts))
                continue

            # Ordered or unordered list.
            ul_m = UL_RE.match(line)
            ol_m = OL_RE.match(line)
            if ul_m or ol_m:
                list_html, i = self._consume_list(lines, i, is_ordered=bool(ol_m))
                blocks.append(list_html)
                continue

            # Paragraph.
            para_lines: list[str] = [line]
            i += 1
            while i < n and lines[i].strip():
                if _is_block_starter(lines, i):
                    break
                para_lines.append(lines[i])
                i += 1
            para_html = render_inline("\n".join(para_lines), self.rewrite_link)
            if in_tight_list:
                blocks.append(para_html)
            else:
                blocks.append(f"<p>{para_html}</p>")

        return "\n".join(blocks)

    def _consume_list(self, lines: list[str], idx: int, is_ordered: bool) -> tuple[str, int]:
        n = len(lines)
        first_m = OL_RE.match(lines[idx]) if is_ordered else UL_RE.match(lines[idx])
        assert first_m is not None
        base_indent = len(first_m.group(1).expandtabs(4))
        start_num = int(first_m.group(2)) if is_ordered else 1
        marker_kind = first_m.group(3) if is_ordered else first_m.group(2)

        items: list[list[str]] = []
        has_blank_between = False

        while idx < n:
            ln = lines[idx]
            m = OL_RE.match(ln) if is_ordered else UL_RE.match(ln)
            if not m:
                break
            ind = len(m.group(1).expandtabs(4))
            kind = m.group(3) if is_ordered else m.group(2)
            if ind != base_indent or kind != marker_kind:
                break

            # Content indent is the column where the item's text starts.
            prefix_len = m.start(3) if not is_ordered else m.start(4)
            content_indent = len(ln[:prefix_len].expandtabs(4))
            first_text = m.group(3) if not is_ordered else m.group(4)
            item_lines: list[str] = [first_text]
            idx += 1

            while idx < n:
                nxt = lines[idx]
                if not nxt.strip():
                    # Look ahead to see if list or item continues after blank lines.
                    peek = idx
                    while peek < n and not lines[peek].strip():
                        peek += 1
                    if peek >= n:
                        idx = peek
                        break
                    peek_ln = lines[peek]
                    peek_indent = len(peek_ln.expandtabs(4)) - len(peek_ln.expandtabs(4).lstrip(" "))
                    # Next line starts a sibling item?
                    sib_m = OL_RE.match(peek_ln) if is_ordered else UL_RE.match(peek_ln)
                    if sib_m:
                        sib_ind = len(sib_m.group(1).expandtabs(4))
                        sib_kind = sib_m.group(3) if is_ordered else sib_m.group(2)
                        if sib_ind == base_indent and sib_kind == marker_kind:
                            has_blank_between = True
                            idx = peek
                            break
                    # Indented continuation block of the current item?
                    if peek_indent >= content_indent:
                        item_lines.append("")
                        idx += 1
                        continue
                    idx = peek
                    break

                nxt_exp = nxt.expandtabs(4)
                nxt_indent = len(nxt_exp) - len(nxt_exp.lstrip(" "))
                if nxt_indent >= content_indent:
                    item_lines.append(nxt_exp[content_indent:])
                    idx += 1
                    continue

                # Check if sibling item or another block ends this list.
                if _is_block_starter(lines, idx):
                    break

                # Lazy continuation line inside paragraph.
                item_lines.append(nxt.lstrip(" \t"))
                idx += 1

            items.append(item_lines)

        tag = "ol" if is_ordered else "ul"
        open_tag = f'<ol start="{start_num}">' if (is_ordered and start_num != 1) else f"<{tag}>"
        rendered_items: list[str] = [open_tag]

        # Decide tightness: loose if blank lines separated items or any item has internal blank lines
        # separating paragraphs.
        loose = has_blank_between
        if not loose:
            for it in items:
                if any(not ln.strip() for ln in it):
                    # Blank line before a nested list/table/code block inside an item still renders cleanly.
                    loose = True
                    break

        for it in items:
            inner = self._render_blocks(it, in_tight_list=not loose)
            rendered_items.append(f"<li>{inner}</li>")
        rendered_items.append(f"</{tag}>")
        return ("\n".join(rendered_items), idx)


def convert_markdown(
    text: str,
    rewrite_link: Callable[[str], str] | None = None,
) -> tuple[str, list[tuple[int, str, str]], set[str]]:
    conv = MarkdownConverter(rewrite_link=rewrite_link)
    body = conv.convert(text)
    all_ids = {hid for _, hid, _ in conv.headings} | conv.explicit_ids
    return body, conv.headings, all_ids


def make_link_rewriter(
    manifest: Manifest,
    current_page: PageSpec,
    page_ids: dict[str, set[str]],
    source_slices: dict[str, list[PageSpec]],
) -> Callable[[str], str]:
    src_dir = posixpath.dirname(current_page.source)

    def rewrite(url: str) -> str:
        if not url or url.startswith(("http://", "https://", "mailto:", "//")):
            return url

        if url.startswith("#"):
            frag = url[1:]
            if frag in page_ids.get(current_page.slug, set()):
                return url
            for sibling in source_slices.get(current_page.source, []):
                if frag in page_ids.get(sibling.slug, set()):
                    return f"{sibling.slug}.html#{frag}"
            if current_page.source == "README.md" and frag == "security":
                # The README's Security section is not on a README slice, but
                # the site has the page for it.
                return "security.html"
            return f"{manifest.github_base}{current_page.source}#{frag}"

        if "#" in url:
            path_part, frag = url.split("#", 1)
        else:
            path_part, frag = url, ""

        # A link straight to a generated page, spelled as the site spells it
        # ("run-it.html"): match it by page slug, wherever the Markdown sits
        # in the repository. Anything else falls through to the path rules.
        if "/" not in path_part and path_part.endswith(".html"):
            slug = path_part[: -len(".html")]
            if slug in page_ids:
                return f"{slug}.html#{frag}" if frag else f"{slug}.html"

        trailing_slash = path_part.endswith("/")
        joined = posixpath.normpath(posixpath.join(src_dir, path_part)) if src_dir else posixpath.normpath(path_part)
        if joined == ".":
            joined = ""
        if joined.startswith("../"):
            # Escaped repo root; leave as-is.
            return url

        if joined in source_slices:
            slices = source_slices[joined]
            chosen = slices[0]
            if frag:
                for cand in slices:
                    if frag in page_ids.get(cand.slug, set()):
                        chosen = cand
                        break
            suffix = f"#{frag}" if frag else ""
            return f"{chosen.slug}.html{suffix}"

        if joined == "site/index.html":
            suffix = f"#{frag}" if frag else ""
            return f"../index.html{suffix}"

        if joined in ("site/channels.html", "site/capabilities.html", "site/security.html"):
            target = posixpath.basename(joined)
            suffix = f"#{frag}" if frag else ""
            return f"{target}{suffix}"

        gh_path = joined + ("/" if trailing_slash and joined else "")
        suffix = f"#{frag}" if frag else ""
        return f"{manifest.github_base}{gh_path}{suffix}"

    return rewrite


DOCS_SCRIPT = """<script>
(function () {
  var btn = document.querySelector(".nav-toggle");
  var nav = document.getElementById("site-nav");
  if (btn && nav) {
    btn.addEventListener("click", function () {
      var open = nav.classList.toggle("open");
      btn.setAttribute("aria-expanded", open ? "true" : "false");
    });
    document.addEventListener("keydown", function (e) {
      if (e.key === "Escape" && nav.classList.contains("open")) {
        nav.classList.remove("open");
        btn.setAttribute("aria-expanded", "false");
        btn.focus();
      }
    });
  }
  var tocLinks = [].slice.call(document.querySelectorAll(".toc a[href^='#']"));
  if (!tocLinks.length) return;
  var targets = tocLinks.map(function (a) {
    return { link: a, el: document.getElementById(a.getAttribute("href").slice(1)) };
  }).filter(function (t) { return t.el; });
  if (!targets.length) return;
  function mark(active) {
    targets.forEach(function (t) {
      var on = t === active;
      t.link.classList.toggle("active", on);
      if (on) t.link.setAttribute("aria-current", "location");
      else t.link.removeAttribute("aria-current");
    });
  }
  function pick() {
    var top = 96;
    var cur = targets[0];
    for (var i = 0; i < targets.length; i++) {
      if (targets[i].el.getBoundingClientRect().top <= top) cur = targets[i];
      else break;
    }
    mark(cur);
  }
  var ticking = false;
  addEventListener("scroll", function () {
    if (ticking) return;
    ticking = true;
    requestAnimationFrame(function () { ticking = false; pick(); });
  }, { passive: true });
  pick();
})();
</script>"""


ALPHA_NOTE = (
    '<aside class="alpha-note" role="note">'
    "<strong>Alpha docs.</strong> "
    "This is alpha software. These pages have not been thoroughly reviewed yet, and they will change. "
    'Read the <a href="./security.html#known-gaps">known gaps</a> before you rely on it, or '
    '<a href="https://github.com/storkme/hostside/issues/new/choose">send feedback</a>.'
    "</aside>"
)

DESCRIPTION_MAX_CHARS = 155


def meta_description(page: PageSpec, body_html: str) -> str:
    """Plain-text summary of the page's first paragraph, at most 155 chars."""
    match = re.search(r"<p>(.*?)</p>", body_html, re.DOTALL)
    if match:
        text = re.sub(r"<[^>]+>", "", match.group(1))
        text = re.sub(r"\s+", " ", html.unescape(text)).strip()
        if text:
            if len(text) > DESCRIPTION_MAX_CHARS:
                cut = text[:DESCRIPTION_MAX_CHARS]
                boundary = cut.rfind(" ")
                if boundary > 0:
                    cut = cut[:boundary]
                text = cut.rstrip()
            return text
    return f"{page.title}: hostside documentation."


def render_page_html(
    manifest: Manifest,
    page: PageSpec,
    body_html: str,
    headings: list[tuple[int, str, str]],
) -> str:
    nav_parts: list[str] = []
    for sec_title, sec_pages in manifest.sections:
        nav_parts.append('<div class="nav-sec">')
        nav_parts.append(f"<h2>{escape_text(sec_title)}</h2>")
        nav_parts.append("<ul>")
        for item in sec_pages:
            cur = ' aria-current="page"' if item.slug == page.slug else ""
            nav_parts.append(
                f'<li><a href="./{escape_attr(item.slug)}.html"{cur}>{escape_text(item.title)}</a></li>'
            )
        nav_parts.append("</ul>")
        nav_parts.append("</div>")
    nav_html = "\n".join(nav_parts)

    toc_entries = [(lvl, hid, txt) for lvl, hid, txt in headings if lvl in (2, 3)]
    if toc_entries:
        toc_items = [
            f'<li class="toc-{lvl}"><a href="#{escape_attr(hid)}">{escape_text(txt)}</a></li>'
            for lvl, hid, txt in toc_entries
        ]
        toc_html = (
            '<aside class="toc" aria-label="On this page">\n'
            "<h2>On this page</h2>\n"
            "<ul>\n"
            + "\n".join(toc_items)
            + "\n</ul>\n</aside>"
        )
    else:
        toc_html = '<aside class="toc" aria-hidden="true"></aside>'

    source_url = f"{manifest.github_base}{page.source}"
    repo_home = manifest.github_base.split("/blob/", 1)[0]

    pages = manifest.pages
    idx = next((i for i, p in enumerate(pages) if p.slug == page.slug), -1)
    prev_page = pages[idx - 1] if idx > 0 else None
    next_page = pages[idx + 1] if 0 <= idx < len(pages) - 1 else None
    pager_parts: list[str] = []
    if prev_page is not None:
        pager_parts.append(
            f'        <a class="prev" href="./{escape_attr(prev_page.slug)}.html">'
            f"<span>Previous</span><strong>\u2190 {escape_text(prev_page.title)}</strong></a>"
        )
    else:
        pager_parts.append('        <span class="spacer" aria-hidden="true"></span>')
    if next_page is not None:
        pager_parts.append(
            f'        <a class="next" href="./{escape_attr(next_page.slug)}.html">'
            f"<span>Next</span><strong>{escape_text(next_page.title)} \u2192</strong></a>"
        )
    pager_html = (
        '      <nav class="pager" aria-label="Adjacent pages">\n'
        + "\n".join(pager_parts)
        + "\n      </nav>\n"
        if (prev_page is not None or next_page is not None)
        else ""
    )

    title_text = f"{page.title} · hostside"
    description = escape_attr(meta_description(page, body_html))
    canonical = f"https://hostside.dev/docs/{page.slug}.html"

    return (
        "<!DOCTYPE html>\n"
        '<html lang="en">\n'
        "<head>\n"
        '<meta charset="utf-8">\n'
        '<meta name="viewport" content="width=device-width, initial-scale=1">\n'
        f"<title>{escape_text(title_text)}</title>\n"
        f'<meta name="description" content="{description}">\n'
        f'<link rel="canonical" href="{escape_attr(canonical)}">\n'
        '<meta property="og:type" content="article">\n'
        '<meta property="og:site_name" content="hostside">\n'
        f'<meta property="og:title" content="{escape_attr(title_text)}">\n'
        f'<meta property="og:description" content="{description}">\n'
        f'<meta property="og:url" content="{escape_attr(canonical)}">\n'
        # The site's one link preview (scripts/site/og-card.html, rendered by og_card.sh).
        '<meta property="og:image" content="https://hostside.dev/og.png">\n'
        '<meta property="og:image:type" content="image/png">\n'
        '<meta property="og:image:width" content="1200">\n'
        '<meta property="og:image:height" content="630">\n'
        '<meta property="og:image:alt" content="The hostside wordmark, split by a red wall. Host side: Holds the keys. Makes the rules. Sandbox side: MicroVMs run the code. And hold nothing.">\n'
        '<meta name="twitter:card" content="summary_large_image">\n'
        '<link rel="icon" href="../favicon.svg" type="image/svg+xml">\n'
        '<link rel="stylesheet" href="./docs.css">\n'
        '<script>document.documentElement.classList.add("js");</script>\n'
        "</head>\n"
        "<body>\n"
        '<a class="skip" href="#content">Skip to content</a>\n'
        '<header class="topbar">\n'
        '  <a class="wm" href="../index.html"><b>host</b><i>side</i></a>\n'
        '  <a class="crumb" href="./index.html">Docs</a>\n'
        f'  <a class="out" href="{escape_attr(repo_home)}">GitHub</a>\n'
        "</header>\n"
        '<div class="nav-bar">\n'
        '  <button type="button" class="nav-toggle" aria-expanded="false" aria-controls="site-nav">Contents</button>\n'
        "</div>\n"
        '<div class="shell">\n'
        '  <nav class="sidebar" id="site-nav" aria-label="Documentation">\n'
        f"{nav_html}\n"
        "  </nav>\n"
        '  <main class="content" id="content">\n'
        f'    <article class="doc{" changes" if page.merges else ""}">\n'
        f"{ALPHA_NOTE}\n"
        f"{body_html}\n"
        f"{pager_html}"
        '      <footer class="doc-foot">\n'
        f'        Source: <a href="{escape_attr(source_url)}">{escape_text(page.source)}</a>\n'
        "      </footer>\n"
        "    </article>\n"
        "  </main>\n"
        f"  {toc_html}\n"
        "</div>\n"
        f"{DOCS_SCRIPT}\n"
        "</body>\n"
        "</html>\n"
    )


def build_all(
    root: Path = ROOT,
    manifest_path: Path = DEFAULT_MANIFEST,
    descriptions: dict[str, str] | None = None,
) -> dict[str, str]:
    """Render every page. When `descriptions` is given, it is filled with each
    page's meta description, by slug, for llms.txt."""
    manifest = load_manifest(manifest_path)

    sliced_md: dict[str, str] = {}
    page_ids: dict[str, set[str]] = {}
    source_slices: dict[str, list[PageSpec]] = {}

    # Pass 1: slice sources and collect heading/explicit IDs for every page.
    for page in manifest.pages:
        src_file = root / page.source
        raw = src_file.read_text(encoding="utf-8")
        sliced = slice_markdown(raw, page.start_heading, page.end_heading)
        sliced = ensure_h1(sliced, page.title, page.h1)
        sliced_md[page.slug] = sliced
        _, _, ids = convert_markdown(sliced)
        page_ids[page.slug] = ids
        source_slices.setdefault(page.source, []).append(page)

    # Pass 2: render with full cross-page link rewriting.
    outputs: dict[str, str] = {}
    for page in manifest.pages:
        rewriter = make_link_rewriter(manifest, page, page_ids, source_slices)
        body_html, headings, ids = convert_markdown(sliced_md[page.slug], rewrite_link=rewriter)
        if page.merges:
            if MERGES_ID in ids:
                raise ValueError(f"{page.source}: an id {MERGES_ID!r} collides with the Every merge section")
            repo_home = manifest.github_base.split("/blob/", 1)[0]
            body_html += merges_placeholder_html(repo_home)
            headings = list(headings) + [(2, MERGES_ID, "Every merge")]
        outputs[f"{page.slug}.html"] = render_page_html(manifest, page, body_html, headings)
        if descriptions is not None:
            descriptions[page.slug] = llms_description(page, body_html)

    return outputs


LLMS_DESCRIPTION_MAX_CHARS = 300


def llms_description(page: PageSpec, body_html: str) -> str:
    """The page's opening, from its first paragraphs, cut at the last whole sentence
    within LLMS_DESCRIPTION_MAX_CHARS; the meta description where no sentence ends there."""
    text = ""
    for match in re.finditer(r"<p>(.*?)</p>", body_html, re.DOTALL):
        para = re.sub(r"<[^>]+>", "", match.group(1))
        para = re.sub(r"\s+", " ", html.unescape(para)).strip()
        text = f"{text} {para}".strip()
        window = text[: LLMS_DESCRIPTION_MAX_CHARS + 1]
        ends = [m.end() for m in re.finditer(r"[.!?](?=\s|$)", window)]
        if ends:
            return window[: ends[-1]]
        if len(text) > LLMS_DESCRIPTION_MAX_CHARS:
            break
    return meta_description(page, body_html)


def render_llms_txt(root: Path, manifest: Manifest, descriptions: dict[str, str]) -> str:
    """The site's llms.txt: README's first line as its summary, then every page of
    the manifest by section, with its description and a link to its Markdown source."""
    readme = (root / "README.md").read_text(encoding="utf-8").splitlines()
    summary = next(
        (line.strip() for line in readme if line.strip() and not line.startswith("#")),
        "",
    )
    repo_home = manifest.github_base.split("/blob/", 1)[0]
    raw_base = manifest.github_base.replace(
        "https://github.com/", "https://raw.githubusercontent.com/", 1
    ).replace("/blob/", "/", 1)
    lines = [
        "# hostside",
        "",
        f"> {summary}",
        "",
        f"The source is at {repo_home}. Each page below is on hostside.dev as HTML,"
        " with a link to its Markdown source after it.",
        "",
        "- [Home page](https://hostside.dev/)",
        "",
    ]
    for sec_title, sec_pages in manifest.sections:
        lines += [f"## {sec_title}", ""]
        for page in sec_pages:
            lines.append(
                f"- [{page.title}](https://hostside.dev/docs/{page.slug}.html):"
                f" {descriptions[page.slug]} ([Markdown]({raw_base}{page.source}))"
            )
        lines.append("")
    return "\n".join(lines)


MERGES_ID = "every-merge"
MERGES_START = "<!-- merges:start -->"
MERGES_END = "<!-- merges:end -->"
MERGES_PAGE = "changes.html"
MERGES_TOP_ID = "changes"  # the page's H1, from slugify_heading("Changes")


def merges_placeholder_html(repo_home: str) -> str:
    """The "Every merge" section as committed: a placeholder between markers."""
    commits = escape_attr(f"{repo_home}/commits/main")
    return (
        f'\n<h2 id="{MERGES_ID}">Every merge</h2>\n'
        "<p>Every change merged to main, newest first, as the public repository's "
        "history records it. Interface changes are also in the tables above.</p>\n"
        f"{MERGES_START}\n"
        "<p>The list is written when the site is published. Until then, see the "
        f'<a href="{commits}">commits on GitHub</a>.</p>\n'
        f"{MERGES_END}\n"
    )


def _git(root: Path, *args: str) -> str:
    env = dict(os.environ, TZ="UTC")
    try:
        # Bytes, decoded here: text mode would turn a CR inside a subject into a newline.
        proc = subprocess.run(
            ["git", "-C", str(root), *args],
            capture_output=True,
            env=env,
            check=False,
        )
    except OSError as exc:
        raise RuntimeError(f"cannot run git: {exc}") from exc
    if proc.returncode != 0:
        err = proc.stderr.decode("utf-8", "replace").strip()
        raise RuntimeError(f"git {' '.join(args)} failed: {err}")
    return proc.stdout.decode("utf-8", "replace")


def render_merges(root: Path, repo_home: str, limit: int = 500) -> str:
    """A table of the first-parent commits of HEAD in `root`, newest first."""
    if _git(root, "rev-parse", "--is-shallow-repository").strip() == "true":
        raise RuntimeError("the history is shallow; check out with fetch-depth: 0")
    log = _git(
        root,
        "log",
        "--first-parent",
        "--date=format-local:%Y-%m-%d",
        # One record per commit, ended by a NUL: a subject can hold any other
        # character, line separators (CR, U+2028) included.
        "--format=%H%x1f%cd%x1f%s%x00",
    )
    commits = []
    for record in log.split("\x00"):
        record = record.lstrip("\n")
        if not record:
            continue
        fields = record.split("\x1f", 2)
        if len(fields) != 3 or not re.fullmatch(r"[0-9a-f]{40,64}", fields[0]):
            raise RuntimeError(f"git log gave a record that isn't sha, date, subject: {record[:80]!r}")
        commits.append(fields)
    if not commits:
        raise RuntimeError("git log found no commits")
    touched = set(_git(root, "log", "--first-parent", "--format=%H", "--", "CHANGELOG.md").split())

    parts = [
        '<div class="table-wrap" tabindex="0"><table>',
        "<thead><tr><th>Date</th><th>Change</th><th>Commit</th></tr></thead>",
        "<tbody>",
    ]
    last_date = None
    for sha, date, subject in commits[:limit]:
        shown = date if date != last_date else ""
        last_date = date
        change = escape_text(subject) if subject.strip() else "(no title)"
        if sha in touched:
            change += f' <a class="cl" href="#{MERGES_TOP_ID}">changelog</a>'
        link = f'<a href="{escape_attr(repo_home)}/commit/{sha}"><code>{sha[:7]}</code></a>'
        parts.append(f'<tr><td class="nw">{shown}</td><td>{change}</td><td class="nw">{link}</td></tr>')
    parts.append("</tbody></table></div>")
    if len(commits) > limit:
        parts.append(
            f'<p>Older merges are in the <a href="{escape_attr(repo_home)}/commits/main">'
            "commit history on GitHub</a>.</p>"
        )
    return "\n".join(parts)


def _row_key(cells: list[str]) -> str:
    """A row's letters and digits, lower case: what a markdown row and its
    rendered HTML have in common, whatever the markup."""
    return re.sub(r"[^0-9a-z]+", "", " ".join(cells).lower())


def changelog_row_commits(root: Path, source: str = "CHANGELOG.md") -> list[tuple[str, str | None]]:
    """Each table row of the changelog, as a key of its text, with the commit
    behind it, in file order.

    `git blame --first-parent` names the merge that last changed each line, and
    that is what the page shows ("last changed"): a row reworded later names the
    rewording. A row still as it was in the commit that created the file was
    backfilled when the changelog began, so its commit says nothing about the
    change: None.
    """
    blame = _git(root, "blame", "--first-parent", "--porcelain", "HEAD", "--", source)
    first = _git(root, "log", "--first-parent", "--diff-filter=A", "--format=%H", "--", source).split()
    created = first[-1] if first else None
    lines: list[tuple[str, str]] = []
    sha = ""
    header_re = re.compile(r"([0-9a-f]{40,64}) \d+ \d+(?: \d+)?")
    for raw in blame.split("\n"):
        if raw.startswith("\t"):
            lines.append((sha, raw[1:].rstrip("\r")))
        elif m := header_re.fullmatch(raw):
            sha = m.group(1)
    rows: list[tuple[str, str | None]] = []
    in_table = False
    for i, (sha, text) in enumerate(lines):
        if TABLE_SEP_RE.match(text) and i > 0 and "|" in lines[i - 1][1]:
            in_table = True
            continue
        if in_table and "|" in text and text.strip():
            cells = [strip_markdown_inline(c) for c in _split_table_row(text)]
            rows.append((_row_key(cells), None if sha == created else sha))
        else:
            in_table = False
    return rows


def annotate_changelog(html_text: str, rows: list[tuple[str, str | None]], repo_home: str) -> str:
    """Give each changelog table a commit column, before the merges section.

    Rendered rows are paired with `rows` in order, and each pair must have the
    same text, so a row can't take another's commit. Raises ValueError when
    they don't pair up.
    """
    cut = html_text.find(f'<h2 id="{MERGES_ID}"')
    if cut < 0:
        raise ValueError("the page has no Every merge heading")
    head, tail = html_text[:cut], html_text[cut:]
    # A table's body may not run past its own </table>.
    table_re = re.compile(r"<table>(<thead><tr>(?:(?!</table>).)*?</tr></thead>)(<tbody>(?:(?!</table>).)*?</tbody>)</table>", re.S)
    row_re = re.compile(r"<tr>(.*?)</tr>", re.S)
    pending = list(rows)

    def row(m: re.Match) -> str:
        if not pending:
            raise ValueError("the page has more changelog rows than git")
        key, sha = pending.pop(0)
        cells = [html.unescape(re.sub(r"<[^>]+>", "", c)) for c in re.findall(r"<td[^>]*>(.*?)</td>", m.group(1), re.S)]
        if _row_key(cells) != key:
            raise ValueError(f"a changelog row doesn't match git's: {' '.join(cells)[:60]!r}")
        if sha is None:
            cell = '<td class="nw"><span class="cl">backfilled</span></td>'
        else:
            cell = f'<td class="nw"><a href="{escape_attr(repo_home)}/commit/{sha}"><code>{sha[:7]}</code></a></td>'
        return f"<tr>{m.group(1)}{cell}</tr>"

    def table(m: re.Match) -> str:
        thead = m.group(1).replace("</tr></thead>", "<th>last changed</th></tr></thead>")
        return f"<table>{thead}{row_re.sub(row, m.group(2))}</table>"

    out = table_re.sub(table, head)
    if pending:
        raise ValueError(f"git has {len(pending)} changelog rows the page doesn't")
    return out + tail


def fill_merges(page_path: Path, root: Path, repo_home: str) -> None:
    """Replace what is between the merges markers in a built page, and give the
    changelog's tables their commits (skipped, with a warning, if they don't pair up)."""
    if not page_path.is_file():
        raise RuntimeError(f"{page_path} does not exist; build the site first")
    text = page_path.read_text(encoding="utf-8")
    if (
        text.count(MERGES_START) != 1
        or text.count(MERGES_END) != 1
        or text.index(MERGES_START) > text.index(MERGES_END)
    ):
        raise RuntimeError(f"{page_path} has no merges markers, or they are out of order")
    head, rest = text.split(MERGES_START)
    mid, tail = rest.split(MERGES_END)
    text = head + MERGES_START + "\n" + render_merges(root, repo_home) + "\n" + MERGES_END + tail
    try:
        text = annotate_changelog(text, changelog_row_commits(root), repo_home)
    except (ValueError, RuntimeError) as exc:
        # The merge list is worth publishing without the commit column.
        print(f"::warning::the changelog's commit column was left out: {exc}")
    page_path.write_text(text, encoding="utf-8")


def write_or_check(
    out_dir: Path = OUT_DIR,
    check: bool = False,
    root: Path = ROOT,
    manifest_path: Path = DEFAULT_MANIFEST,
) -> list[str]:
    descriptions: dict[str, str] = {}
    outputs = build_all(root=root, manifest_path=manifest_path, descriptions=descriptions)
    llms_text = render_llms_txt(root, load_manifest(manifest_path), descriptions)
    llms_target = out_dir.parent / LLMS_TXT
    diffs: list[str] = []

    def _label(target: Path) -> str:
        try:
            return str(target.relative_to(root))
        except ValueError:
            return str(target)

    if check:
        for fname in sorted(outputs):
            target = out_dir / fname
            if not target.is_file():
                diffs.append(f"missing: {_label(target)}")
                continue
            current = target.read_text(encoding="utf-8")
            if current != outputs[fname]:
                diffs.append(f"out of date: {_label(target)}")
        if out_dir.is_dir():
            for existing in sorted(out_dir.glob("*.html")):
                if existing.name not in outputs:
                    diffs.append(f"unexpected: {_label(existing)}")
        if not llms_target.is_file():
            diffs.append(f"missing: {_label(llms_target)}")
        elif llms_target.read_text(encoding="utf-8") != llms_text:
            diffs.append(f"out of date: {_label(llms_target)}")
        return diffs

    out_dir.mkdir(parents=True, exist_ok=True)
    for fname in sorted(outputs):
        (out_dir / fname).write_text(outputs[fname], encoding="utf-8")
    for existing in sorted(out_dir.glob("*.html")):
        if existing.name not in outputs:
            existing.unlink()
    llms_target.write_text(llms_text, encoding="utf-8")
    return []


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Build or check the hostside docs site.")
    parser.add_argument(
        "--check",
        action="store_true",
        help="Exit 1 and list files if site/docs/ differs from generated output.",
    )
    parser.add_argument(
        "--merges",
        action="store_true",
        help="For the publish workflow: fill the Every merge list from git history "
        "into the built site/docs/changes.html. Afterwards --check reports "
        "changes.html out of date until the page is rebuilt.",
    )
    args = parser.parse_args(argv)

    if args.merges:
        if args.check:
            parser.error("--merges and --check cannot be used together")
        try:
            manifest = load_manifest()
            repo_home = manifest.github_base.split("/blob/", 1)[0]
            fill_merges(OUT_DIR / MERGES_PAGE, ROOT, repo_home)
        except (RuntimeError, ValueError) as exc:
            print(f"docs-site: {exc}", file=sys.stderr)
            return 1
        print(f"docs-site: filled the merges list in {MERGES_PAGE}")
        return 0

    diffs = write_or_check(check=args.check)
    if args.check:
        if diffs:
            for item in diffs:
                print(item, file=sys.stderr)
            return 1
        print(f"docs-site: clean ({len(list(OUT_DIR.glob('*.html')))} pages)")
        return 0
    print(f"docs-site: generated {len(list(OUT_DIR.glob('*.html')))} pages in site/docs/")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
