#!/usr/bin/env python3
"""Tests for scripts/site/build.py and link integrity across site/."""

from __future__ import annotations

import contextlib
import html
import io
import os
import posixpath
import re
import subprocess
import sys
import tempfile
import unittest
from html.parser import HTMLParser
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parents[1]
SITE_DIR = REPO_ROOT / "site"

sys.path.insert(0, str(HERE))
import build  # noqa: E402


class _HtmlLinkExtractor(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.ids: set[str] = set()
        self.refs: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attr_map = dict(attrs)
        elem_id = attr_map.get("id")
        if elem_id:
            self.ids.add(elem_id)
        if tag in ("a", "link") and attr_map.get("href"):
            self.refs.append(attr_map["href"])  # type: ignore[arg-type]
        if tag in ("img", "script") and attr_map.get("src"):
            self.refs.append(attr_map["src"])  # type: ignore[arg-type]
        if tag == "meta" and (attr_map.get("http-equiv") or "").lower() == "refresh":
            content = attr_map.get("content") or ""
            m = re.search(r"url\s*=\s*([^\s;]+)", content, re.IGNORECASE)
            if m:
                self.refs.append(m.group(1))

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.handle_starttag(tag, attrs)


class ConverterTest(unittest.TestCase):
    def test_headings_and_deduplicated_ids(self) -> None:
        md = "# Title\n\n## Repeat\n\n### `Repeat`!\n\n## Repeat\n"
        out, headings, ids = build.convert_markdown(md)
        self.assertIn('<h1 id="title">Title</h1>', out)
        self.assertIn('<h2 id="repeat">Repeat</h2>', out)
        self.assertIn('<h3 id="repeat-1"><code>Repeat</code>!</h3>', out)
        self.assertIn('<h2 id="repeat-2">Repeat</h2>', out)
        self.assertEqual([h[1] for h in headings], ["title", "repeat", "repeat-1", "repeat-2"])
        self.assertEqual(ids, {"title", "repeat", "repeat-1", "repeat-2"})

    def test_paragraphs_emphasis_strong_and_underscores(self) -> None:
        md = (
            "A *calm* and **bold** line with ***both*** and ~~old~~.\n"
            "Keep foo_bar_baz literal, and *outer **inner** and *nested* text*.\n"
        )
        out, _, _ = build.convert_markdown(md)
        self.assertIn("<em>calm</em>", out)
        self.assertIn("<strong>bold</strong>", out)
        self.assertIn("<strong><em>both</em></strong>", out)
        self.assertIn("<del>old</del>", out)
        self.assertIn("foo_bar_baz", out)
        self.assertIn("<em>outer <strong>inner</strong> and <em>nested</em> text</em>", out)

    def test_inline_code_and_multiticks(self) -> None:
        md = "Use `a < b & c` and ``keep `tick` inside``.\n"
        out, _, _ = build.convert_markdown(md)
        self.assertIn("<code>a &lt; b &amp; c</code>", out)
        self.assertIn("<code>keep `tick` inside</code>", out)

    def test_fenced_code_blocks_and_escaping(self) -> None:
        md = (
            "Text with < and & and <path> and <script>alert(1)</script>.\n\n"
            "```html\n"
            '<script>alert("x & y")</script>\n'
            "```\n\n"
            "~~~\n"
            "plain <block>\n"
            "~~~\n"
        )
        out, _, _ = build.convert_markdown(md)
        self.assertIn("Text with &lt; and &amp; and &lt;path&gt; and &lt;script&gt;alert(1)&lt;/script&gt;.", out)
        self.assertIn(
            '<pre tabindex="0"><code class="language-html">&lt;script&gt;alert("x &amp; y")&lt;/script&gt;\n</code></pre>',
            out,
        )
        self.assertIn('<pre tabindex="0"><code>plain &lt;block&gt;\n</code></pre>', out)
        self.assertNotIn("<script>", out)

    def test_gfm_table_with_alignment_and_code_pipes(self) -> None:
        md = (
            "| left | center | right | default |\n"
            "|:---|:---:|---:|---|\n"
            "| `a|b` | x \\| y | 42 | plain |\n"
        )
        out, _, _ = build.convert_markdown(md)
        self.assertIn('<div class="table-wrap" tabindex="0"><table>', out)
        self.assertIn('<th style="text-align:left">left</th>', out)
        self.assertIn('<th style="text-align:center">center</th>', out)
        self.assertIn('<th style="text-align:right">right</th>', out)
        self.assertIn("<th>default</th>", out)
        self.assertIn('<td style="text-align:left"><code>a|b</code></td>', out)
        self.assertIn('<td style="text-align:center">x | y</td>', out)
        self.assertIn('<td style="text-align:right">42</td>', out)

    def test_lists_nesting_and_nested_blocks(self) -> None:
        md = (
            "- one\n"
            "  - nested a\n"
            "  - nested b\n"
            "- two\n"
            "  1. sub 1\n"
            "  2. sub 2\n\n"
            "3. start at three\n"
            "4. four with code:\n\n"
            "   ```sh\n"
            "   echo hi\n"
            "   ```\n"
        )
        out, _, _ = build.convert_markdown(md)
        self.assertIn("<ul>\n<li>one\n<ul>\n<li>nested a</li>\n<li>nested b</li>\n</ul></li>", out)
        self.assertIn("<ol>\n<li>sub 1</li>\n<li>sub 2</li>\n</ol>", out)
        self.assertIn('<ol start="3">', out)
        self.assertIn('<pre tabindex="0"><code class="language-sh">echo hi\n</code></pre>', out)

    def test_blockquote_hr_linebreaks_and_inline_html(self) -> None:
        md = (
            "> Quoted **text**\n"
            "> second line\n\n"
            "---\n\n"
            "line one  \n"
            "line two\\\n"
            "line three<br>with <span class=\"ok\">html</span> and <https://example.org/?a=1&b=2>\n"
        )
        out, _, _ = build.convert_markdown(md)
        self.assertIn("<blockquote>\n<p>Quoted <strong>text</strong>\nsecond line</p>\n</blockquote>", out)
        self.assertIn("<hr>", out)
        self.assertIn("line one<br>\nline two<br>\nline three<br>with <span class=\"ok\">html</span>", out)
        self.assertIn(
            '<a href="https://example.org/?a=1&amp;b=2">https://example.org/?a=1&amp;b=2</a>',
            out,
        )

    def test_block_html_passthrough(self) -> None:
        md = (
            '<figure class="figure">\n'
            '  <svg viewBox="0 0 10 10"><rect width="10" height="10"/></svg>\n'
            "  <figcaption>Caption</figcaption>\n"
            "</figure>\n"
        )
        out, _, _ = build.convert_markdown(md)
        self.assertIn('<figure class="figure">', out)
        self.assertIn('<svg viewBox="0 0 10 10"><rect width="10" height="10"/></svg>', out)

    def test_slice_markdown_ignores_fenced_hash(self) -> None:
        md = (
            "# Top\n\nIntro\n\n"
            "## Keep\n\n```sh\n# Stop\n```\n\nBody\n\n"
            "## Stop\n\nAfter\n"
        )
        sliced = build.slice_markdown(md, start_heading="Keep", end_heading="Stop")
        self.assertIn("## Keep", sliced)
        self.assertIn("# Stop", sliced)
        self.assertIn("Body", sliced)
        self.assertNotIn("After", sliced)


class H1OverrideTest(unittest.TestCase):
    def test_no_override_keeps_markdown_h1(self) -> None:
        md = "# Own title: step 2 of proposal 0003\n\nBody.\n"
        self.assertEqual(build.ensure_h1(md, "Nav title"), md)

    def test_override_replaces_markdown_h1(self) -> None:
        md = "# The runner and the proxy: step 2 of proposal 0003\n\nBody.\n"
        self.assertEqual(
            build.ensure_h1(md, "The runner", "The runner"),
            "# The runner\n\nBody.\n",
        )

    def test_override_prepends_when_document_has_no_h1(self) -> None:
        md = "## Straight to sections\n\nBody.\n"
        self.assertEqual(
            build.ensure_h1(md, "Engine", "The engine"),
            "# The engine\n\n## Straight to sections\n\nBody.\n",
        )
        self.assertEqual(
            build.ensure_h1(md, "Engine"),
            "# Engine\n\n## Straight to sections\n\nBody.\n",
        )

    def test_manifest_h1_overrides_markdown_h1_in_built_page(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "docs").mkdir()
            (root / "docs" / "thing.md").write_text(
                "# The thing: step 2 of proposal 0003\n\nOpening line.\n\n"
                "## A section\n\nText.\n",
                encoding="utf-8",
            )
            manifest = root / "nav.toml"
            manifest.write_text(
                'github_base = "https://github.com/example/repo/blob/main/"\n'
                "[[sections]]\n"
                'title = "Reference"\n'
                "  [[sections.pages]]\n"
                '  slug = "thing"\n'
                '  title = "The thing"\n'
                '  source = "docs/thing.md"\n'
                '  h1 = "The thing"\n',
                encoding="utf-8",
            )
            outputs = build.build_all(root=root, manifest_path=manifest)
            page = outputs["thing.html"]
            self.assertIn('<h1 id="the-thing">The thing</h1>', page)
            self.assertNotIn("proposal-0003", page)
            self.assertIn('<h2 id="a-section">A section</h2>', page)
            # The generated H1 carries the site title, not the source's.
            self.assertNotIn("step 2 of proposal", page)


class LinkRewritingTest(unittest.TestCase):
    def test_link_rewriting_rules(self) -> None:
        p_index = build.PageSpec("Start", "index", "Overview", "README.md", None, "Requirements")
        p_run = build.PageSpec("Start", "run-it", "Run it", "README.md", "Requirements", "Other")
        p_cap = build.PageSpec("Ref", "cap", "Cap", "docs/cap.md")
        manifest = build.Manifest(
            github_base="https://github.com/storkme/hostside/blob/main/",
            sections=(("Start", (p_index, p_run)), ("Ref", (p_cap,))),
        )
        page_ids = {
            "index": {"hostside", "the-parts"},
            "run-it": {"run-it", "requirements"},
            "cap": {"cap", "known-weaknesses"},
        }
        source_slices = {
            "README.md": [p_index, p_run],
            "docs/cap.md": [p_cap],
        }

        rw_readme = build.make_link_rewriter(manifest, p_index, page_ids, source_slices)
        self.assertEqual(rw_readme("#the-parts"), "#the-parts")
        self.assertEqual(rw_readme("#requirements"), "run-it.html#requirements")
        self.assertEqual(
            rw_readme("#security"),
            "security.html",
        )
        self.assertEqual(
            rw_readme("#elsewhere"),
            "https://github.com/storkme/hostside/blob/main/README.md#elsewhere",
        )
        self.assertEqual(rw_readme("docs/cap.md"), "cap.html")
        self.assertEqual(rw_readme("docs/cap.md#known-weaknesses"), "cap.html#known-weaknesses")
        self.assertEqual(rw_readme("run-it.html"), "run-it.html")
        self.assertEqual(rw_readme("site/index.html"), "../index.html")
        self.assertEqual(
            rw_readme("docs/README.md"),
            "https://github.com/storkme/hostside/blob/main/docs/README.md",
        )
        self.assertEqual(
            rw_readme("deploy/"),
            "https://github.com/storkme/hostside/blob/main/deploy/",
        )
        self.assertEqual(rw_readme("https://example.org/x"), "https://example.org/x")

        rw_cap = build.make_link_rewriter(manifest, p_cap, page_ids, source_slices)
        self.assertEqual(rw_cap("../README.md"), "index.html")
        self.assertEqual(rw_cap("../README.md#requirements"), "run-it.html#requirements")
        self.assertEqual(rw_cap("cap.html"), "cap.html")
        self.assertEqual(
            rw_cap("no-such-page.html"),
            "https://github.com/storkme/hostside/blob/main/docs/no-such-page.html",
        )
        self.assertEqual(
            rw_cap("../deploy/hostside-gateway.toml"),
            "https://github.com/storkme/hostside/blob/main/deploy/hostside-gateway.toml",
        )


class HighlightTest(unittest.TestCase):
    _SPAN_RE = re.compile(r"</?span[^>]*>")

    def _assert_roundtrip(self, code: str, lang: str) -> str:
        out = build.highlight_code(code, lang)
        self.assertEqual(html.unescape(self._SPAN_RE.sub("", out)), code)
        return out

    def test_highlight_toml(self) -> None:
        src = (
            '[clients.assistant.grants."git.fetch"]\n'
            'scope = { repos = ["org/repo"], count = 42, ok = true } # note\n'
        )
        out = self._assert_roundtrip(src, "toml")
        self.assertIn('<span class="hl-section">[clients.assistant.grants."git.fetch"]</span>', out)
        self.assertIn('<span class="hl-key">scope</span>', out)
        self.assertIn('<span class="hl-key">repos</span>', out)
        self.assertIn('<span class="hl-string">"org/repo"</span>', out)
        self.assertIn('<span class="hl-number">42</span>', out)
        self.assertIn('<span class="hl-keyword">true</span>', out)
        self.assertIn('<span class="hl-comment"># note</span>', out)

    def test_highlight_sh_bash_console(self) -> None:
        src = (
            '$ export HOSTSIDE_HOLD_DIR="$HOME/stack" # dir\n'
            'HOSTSIDE_HOLD=1 scripts/kvm_proof.sh && echo \'ok\'\n'
        )
        for alias in ("sh", "bash", "console"):
            out = self._assert_roundtrip(src, alias)
            self.assertIn('<span class="hl-keyword">export</span>', out)
            self.assertIn('<span class="hl-var">HOSTSIDE_HOLD_DIR</span>', out)
            self.assertIn('<span class="hl-var">$HOME</span>', out)
            self.assertIn('<span class="hl-var">HOSTSIDE_HOLD</span>', out)
            self.assertIn('<span class="hl-number">1</span>', out)
            self.assertIn('<span class="hl-punct">&amp;&amp;</span>', out)
            self.assertIn("<span class=\"hl-string\">'ok'</span>", out)
            self.assertIn('<span class="hl-comment"># dir</span>', out)

    def test_highlight_json(self) -> None:
        src = '{"name": "sw-1", "vcpus": 2, "persistent": false, "snapshot": null}'
        out = self._assert_roundtrip(src, "json")
        self.assertIn('<span class="hl-key">"name"</span>', out)
        self.assertIn('<span class="hl-string">"sw-1"</span>', out)
        self.assertIn('<span class="hl-number">2</span>', out)
        self.assertIn('<span class="hl-keyword">false</span>', out)
        self.assertIn('<span class="hl-keyword">null</span>', out)
        self.assertIn('<span class="hl-punct">:</span>', out)

    def test_highlight_rust(self) -> None:
        src = (
            "/// doc comment\n"
            "#[derive(Debug)]\n"
            "pub struct Counters {\n"
            "    pub refused: BTreeMap<&'static str, u64>, /* nested /* ok */ */\n"
            "    pub tag: &'static str,\n"
            "}\n"
            'const X: u32 = 42; // "quoted"\n'
        )
        out = self._assert_roundtrip(src, "rust")
        self.assertIn('<span class="hl-comment">/// doc comment</span>', out)
        self.assertIn('<span class="hl-section">#[derive(Debug)]</span>', out)
        self.assertIn('<span class="hl-keyword">pub</span>', out)
        self.assertIn('<span class="hl-keyword">struct</span>', out)
        self.assertIn('<span class="hl-key">BTreeMap</span>', out)
        self.assertIn('<span class="hl-var">\'static</span>', out)
        self.assertIn('<span class="hl-key">u64</span>', out)
        self.assertIn('<span class="hl-number">42</span>', out)
        self.assertIn('<span class="hl-comment">/* nested /* ok */ */</span>', out)

    def test_highlight_python(self) -> None:
        src = (
            "#!/usr/bin/env python3\n"
            "@dataclass\n"
            "def run(x: int = 42) -> bool:\n"
            '    """docstring"""\n'
            '    return x == 42 and "hi" != "" # ok\n'
        )
        out = self._assert_roundtrip(src, "python")
        self.assertIn('<span class="hl-comment">#!/usr/bin/env python3</span>', out)
        self.assertIn('<span class="hl-section">@dataclass</span>', out)
        self.assertIn('<span class="hl-keyword">def</span>', out)
        self.assertIn('<span class="hl-keyword">return</span>', out)
        self.assertIn('<span class="hl-string">"""docstring"""</span>', out)
        self.assertIn('<span class="hl-string">"hi"</span>', out)
        self.assertIn('<span class="hl-number">42</span>', out)
        self.assertIn('<span class="hl-comment"># ok</span>', out)

    def test_highlight_http(self) -> None:
        src = (
            "POST /v1/sandboxes/sw-1/stream?port=3000 HTTP/1.1\n"
            "Connection: Upgrade\n\n"
            "HTTP/1.1 409 Conflict\n"
            '{"error": {"code": "broker_not_running"}}\n'
        )
        out = self._assert_roundtrip(src, "http")
        self.assertIn('<span class="hl-keyword">POST</span>', out)
        self.assertIn('<span class="hl-keyword">HTTP/1.1</span>', out)
        self.assertIn('<span class="hl-key">Connection</span><span class="hl-punct">:</span> Upgrade', out)
        self.assertIn('<span class="hl-number">409</span>', out)
        self.assertIn('<span class="hl-key">"error"</span>', out)
        self.assertIn('<span class="hl-string">"broker_not_running"</span>', out)

    def test_highlight_text_and_inline_not_highlighted(self) -> None:
        md = (
            "Inline `{\"a\": 1}` and `export FOO=1` stay plain.\n\n"
            "```text\n"
            "d /run/hostside-gateway 0755 hostside-gateway hostside-gateway -\n"
            "```\n"
        )
        out, _, _ = build.convert_markdown(md)
        self.assertIn('<code>{"a": 1}</code>', out)
        self.assertIn("<code>export FOO=1</code>", out)
        self.assertIn('<code class="language-text">d /run/hostside-gateway 0755 hostside-gateway hostside-gateway -\n</code>', out)
        self.assertNotIn("<span", out)

    def test_no_language_inference(self) -> None:
        # JSON object and JSON-lines
        self.assertEqual(build.infer_language('{"ok": true, "n": 1}'), "json")
        self.assertEqual(
            build.infer_language('{"stream": "stdout"}\n{"exit_code": 0}'),
            "json",
        )
        # TOML
        self.assertEqual(build.infer_language('[listen]\nport = 8080\n'), "toml")
        self.assertEqual(build.infer_language('timeout_ms = 600000\n'), "toml")
        # Shell
        self.assertEqual(build.infer_language('mkdir -p "$HOME/x"\nexport FOO=1\n'), "sh")
        self.assertEqual(build.infer_language('ANTHROPIC_API_KEY=dummy\n'), "sh")
        self.assertEqual(build.infer_language('#!/bin/bash\nmy_custom_tool\n'), "sh")
        # Conservative plain fallbacks
        self.assertEqual(build.infer_language("d /run/hostside-gateway 0755 root root -"), "")
        self.assertEqual(build.infer_language("frame = u32_be length | u8 type"), "")
        self.assertEqual(build.infer_language("console=ttyS0 reboot=k panic=1"), "")
        self.assertEqual(build.infer_language("plain <block>"), "")

        # End-to-end unlabeled fence conversion
        md = '```\n{"k": 1}\n```\n'
        out, _, _ = build.convert_markdown(md)
        self.assertIn('<code class="language-json">', out)
        self.assertIn('<span class="hl-key">"k"</span>', out)

    def test_escaping_inside_highlighted_strings(self) -> None:
        cases = [
            ("json", '{"msg": "<script>alert(1 & 2)</script>"}'),
            ("toml", 'msg = "<script>alert(1 & 2)</script>"'),
            ("python", 'msg = "<script>alert(1 & 2)</script>"'),
            ("rust", 'let msg = "<script>alert(1 & 2)</script>";'),
            ("sh", 'export MSG="<script>alert(1 & 2)</script>"'),
            ("http", 'HTTP/1.1 200 OK\n\n{"msg": "<script>alert(1 & 2)</script>"}'),
        ]
        for lang, src in cases:
            with self.subTest(lang=lang):
                out = self._assert_roundtrip(src, lang)
                self.assertNotIn("<script>", out)
                self.assertIn("&lt;script&gt;", out)
                self.assertIn("&amp;", out)
                self.assertIn('<span class="hl-string">', out)


class PageChromeTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.outputs = build.build_all()

    def test_alpha_note_on_every_page_before_h1(self) -> None:
        for name, out in sorted(self.outputs.items()):
            with self.subTest(page=name):
                note = '<aside class="alpha-note" role="note">'
                note_pos = out.find(note)
                self.assertGreaterEqual(note_pos, 0, f"{name}: alpha note missing")
                article_pos = out.find('<article class="doc')
                self.assertGreaterEqual(article_pos, 0)
                self.assertLess(article_pos, note_pos, f"{name}: alpha note not first child of article")
                h1_pos = out.find("<h1")
                self.assertGreaterEqual(h1_pos, 0)
                self.assertLess(note_pos, h1_pos, f"{name}: alpha note not before <h1>")
                snippet = out[note_pos : note_pos + len(note) + 300]
                self.assertIn(
                    '<a href="./security.html#known-gaps">known gaps</a>',
                    snippet,
                    f"{name}: alpha note lacks known-gaps link",
                )

    def test_meta_description_and_canonical_on_every_page(self) -> None:
        for name, out in sorted(self.outputs.items()):
            slug = name.removesuffix(".html")
            with self.subTest(page=name):
                desc = re.search(r'<meta name="description" content="([^"]*)"', out)
                self.assertIsNotNone(desc, f"{name}: missing meta description")
                self.assertTrue(desc.group(1), f"{name}: empty meta description")
                canonical = re.search(r'<link rel="canonical" href="([^"]*)"', out)
                self.assertIsNotNone(canonical, f"{name}: missing canonical link")
                self.assertEqual(
                    canonical.group(1),
                    f"https://hostside.dev/docs/{slug}.html",
                    f"{name}: wrong canonical URL",
                )

    def test_meta_description_truncation_and_fallback(self) -> None:
        page = build.PageSpec("S", "demo", "Demo", "docs/demo.md")
        # Cuts long first paragraphs to <=155 chars at a word boundary.
        body = "<p>" + ("word " * 60).strip() + "</p>"
        desc = build.meta_description(page, body)
        self.assertLessEqual(len(desc), 155)
        self.assertTrue(desc.endswith("word"))
        # Falls back to a title-based description when there is no paragraph.
        self.assertEqual(
            build.meta_description(page, "<h1>no paragraph here</h1>"),
            "Demo: hostside documentation.",
        )
        # Entities are unescaped before measuring and re-escaped for the attribute.
        self.assertEqual(build.meta_description(page, "<p>A &amp; B</p>"), "A & B")


class SiteIntegrityTest(unittest.TestCase):
    def test_deterministic_and_check_clean(self) -> None:
        first = build.build_all()
        second = build.build_all()
        self.assertEqual(first, second)
        diffs = build.write_or_check(check=True)
        self.assertEqual(diffs, [], f"site/docs/ is out of date: {diffs}")

    def test_check_detects_stale_output(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp) / "docs"
            build.write_or_check(out_dir=out_dir, check=False)
            self.assertEqual(build.write_or_check(out_dir=out_dir, check=True), [])
            target = out_dir / "quickstart.html"
            target.write_text(target.read_text(encoding="utf-8") + "<!-- stale -->", encoding="utf-8")
            diffs = build.write_or_check(out_dir=out_dir, check=True)
            self.assertEqual(len(diffs), 1)
            self.assertTrue(diffs[0].startswith("out of date:"))
            self.assertTrue(diffs[0].endswith("quickstart.html"))

    def test_llms_txt_lists_every_page_and_is_checked(self) -> None:
        manifest = build.load_manifest()
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp) / "docs"
            build.write_or_check(out_dir=out_dir, check=False)
            llms = Path(tmp) / build.LLMS_TXT
            text = llms.read_text(encoding="utf-8")
            self.assertTrue(text.startswith("# hostside\n\n> "), text[:80])
            raw_base = "https://raw.githubusercontent.com/storkme/hostside/main/"
            for sec_title, pages in manifest.sections:
                self.assertIn(f"\n## {sec_title}\n", text)
                for page in pages:
                    self.assertIn(f"- [{page.title}](https://hostside.dev/docs/{page.slug}.html): ", text)
                    self.assertIn(f"([Markdown]({raw_base}{page.source}))", text)
            llms.write_text(text + "stale\n", encoding="utf-8")
            diffs = build.write_or_check(out_dir=out_dir, check=True)
            self.assertEqual(diffs, [f"out of date: {llms}"])
            llms.unlink()
            self.assertEqual(build.write_or_check(out_dir=out_dir, check=True), [f"missing: {llms}"])

    def test_all_internal_links_and_fragments_resolve(self) -> None:
        html_files = sorted(SITE_DIR.rglob("*.html"))
        self.assertGreater(len(html_files), 0)

        parsed: dict[Path, _HtmlLinkExtractor] = {}
        for html_file in html_files:
            ext = _HtmlLinkExtractor()
            ext.feed(html_file.read_text(encoding="utf-8"))
            parsed[html_file.resolve()] = ext

        broken: list[str] = []
        for html_file, ext in parsed.items():
            rel_src = html_file.relative_to(SITE_DIR)
            for ref in ext.refs:
                if ref.startswith(("http://", "https://", "mailto:", "//", "data:")):
                    continue
                if "#" in ref:
                    path_part, frag = ref.split("#", 1)
                else:
                    path_part, frag = ref, ""

                if not path_part:
                    target = html_file
                else:
                    joined = posixpath.normpath(
                        posixpath.join(str(rel_src.parent).replace(os.sep, "/"), path_part)
                    )
                    if path_part.endswith("/"):
                        joined = posixpath.join(joined, "index.html")
                    # "/docs/" starts from the site's root, whichever page it is on.
                    target = (SITE_DIR / joined.lstrip("/")).resolve()
                    if target.is_dir():
                        target = (target / "index.html").resolve()

                if not target.is_file():
                    broken.append(f"{rel_src}: missing target {ref!r} -> {target}")
                    continue

                if frag and target.suffix == ".html":
                    target_ids = parsed.get(target)
                    if target_ids is None or frag not in target_ids.ids:
                        broken.append(f"{rel_src}: missing fragment #{frag} in {target.relative_to(SITE_DIR)}")

        self.assertEqual(broken, [], "Broken internal links:\n" + "\n".join(broken))

    def test_the_404_page_works_at_any_depth(self) -> None:
        # GitHub Pages serves it at the missing address itself, /docs/no/such/page say.
        text = (SITE_DIR / "404.html").read_text(encoding="utf-8")
        ext = _HtmlLinkExtractor()
        ext.feed(text)
        fonts = re.findall(r'url\("([^"]*)"\)', text)
        self.assertGreater(len(fonts), 0)
        for font in fonts:
            self.assertTrue((SITE_DIR / font.lstrip("/")).is_file(), font)
        for ref in ext.refs + fonts:
            self.assertRegex(ref, r"^/(?!/)")


class MergesTest(unittest.TestCase):
    HOME = "https://github.com/example/repo"

    def _git(self, repo: Path, *args: str, date: str | None = None) -> str:
        env = dict(os.environ, GIT_CONFIG_GLOBAL="/dev/null", GIT_CONFIG_SYSTEM="/dev/null")
        if date:
            env["GIT_AUTHOR_DATE"] = env["GIT_COMMITTER_DATE"] = date
        return subprocess.run(
            ["git", "-C", str(repo), *args], check=True, capture_output=True, text=True, env=env
        ).stdout.strip()

    def _make_repo(self, tmp: str) -> Path:
        repo = Path(tmp) / "repo"
        repo.mkdir()
        self._git(repo, "init", "-q", "-b", "main")
        for k, v in (("user.name", "T"), ("user.email", "t@example.com"), ("commit.gpgsign", "false")):
            self._git(repo, "config", k, v)
        plan = [
            ("a.txt", "Add a", "2026-12-01T10:00:00+00:00"),
            ("CHANGELOG.md", "Change the API", "2026-12-01T12:00:00+00:00"),
            ("b.txt", "Escape <b>&amp; things", "2026-12-02T09:00:00+00:00"),
            ("c.txt", "Add c", "2026-12-02T11:00:00+00:00"),
        ]
        for fname, subject, date in plan:
            (repo / fname).write_text(subject)
            self._git(repo, "add", fname)
            self._git(repo, "commit", "-q", "-m", subject, date=date)
        return repo

    def test_rows_dates_escaping_links(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = self._make_repo(tmp)
            shas = self._git(repo, "log", "--format=%H").splitlines()  # newest first
            out = build.render_merges(repo, self.HOME)
        rows = re.findall(r"<tr><td[^>]*>.*?</tr>", out)
        self.assertEqual(len(rows), 4)
        self.assertIn("Add c", rows[0])
        self.assertIn("Add a", rows[3])
        self.assertIn("2026-12-02", rows[0])
        self.assertNotIn("2026-12-02", rows[1])
        self.assertIn("2026-12-01", rows[2])
        self.assertNotIn("2026-12-01", rows[3])
        self.assertEqual(out.count("2026-12-02"), 1)
        self.assertEqual(out.count("2026-12-01"), 1)
        self.assertIn("Escape &lt;b&gt;&amp;amp; things", rows[1])
        self.assertNotIn("<b>", out)
        self.assertEqual(out.count('class="cl"'), 1)
        self.assertIn('class="cl"', rows[2])
        self.assertIn("Change the API", rows[2])
        for row, sha in zip(rows, shas):
            self.assertIn(f'<a href="{self.HOME}/commit/{sha}"><code>{sha[:7]}</code></a>', row)
        self.assertNotIn("Older merges", out)
        self.assertTrue(out.startswith('<div class="table-wrap" tabindex="0"><table>'))

    def test_odd_subjects_stay_one_row_each(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = self._make_repo(tmp)
            (repo / "d.txt").write_text("d")
            self._git(repo, "add", "d.txt")
            self._git(repo, "commit", "-q", "-m", "Line\u2028separator\rand CR", date="2026-12-03T09:00:00+00:00")
            (repo / "e.txt").write_text("e")
            self._git(repo, "add", "e.txt")
            self._git(repo, "commit", "-q", "--allow-empty-message", "-m", "", date="2026-12-03T10:00:00+00:00")
            out = build.render_merges(repo, self.HOME)
        rows = re.findall(r"<tr><td[^>]*>.*?</tr>", out, re.S)
        self.assertEqual(len(rows), 6)
        self.assertIn("(no title)", rows[0])
        self.assertIn("Line\u2028separator", rows[1])

    def test_first_parent_only(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = self._make_repo(tmp)
            self._git(repo, "checkout", "-q", "-b", "side")
            (repo / "s.txt").write_text("s")
            self._git(repo, "add", "s.txt")
            self._git(repo, "commit", "-q", "-m", "A side commit", date="2026-12-03T09:00:00+00:00")
            self._git(repo, "checkout", "-q", "main")
            self._git(repo, "merge", "-q", "--no-ff", "-m", "Merge the side", "side", date="2026-12-03T10:00:00+00:00")
            out = build.render_merges(repo, self.HOME)
        self.assertIn("Merge the side", out)
        self.assertNotIn("A side commit", out)

    def test_fill_refuses_markers_out_of_order(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = self._make_repo(tmp)
            page = Path(tmp) / "changes.html"
            page.write_text(f"a{build.MERGES_END}b{build.MERGES_START}c")
            with self.assertRaises(RuntimeError):
                build.fill_merges(page, repo, self.HOME)
            self.assertEqual(page.read_text(), f"a{build.MERGES_END}b{build.MERGES_START}c")

    def _changelog_repo(self, tmp: str) -> tuple[Path, str, str]:
        repo = Path(tmp) / "cl"
        repo.mkdir()
        self._git(repo, "init", "-q", "-b", "main")
        for k, v in (("user.name", "T"), ("user.email", "t@example.com"), ("commit.gpgsign", "false")):
            self._git(repo, "config", k, v)
        first = "# Changelog\n\n## A\n\n| date | change |\n|---|---|\n| 2 | old two |\n| 1 | old one |\n\n## B\n\n| date | change |\n|---|---|\n| 1 | old b |\n"
        (repo / "CHANGELOG.md").write_text(first)
        self._git(repo, "add", "CHANGELOG.md")
        self._git(repo, "commit", "-q", "-m", "Start the changelog", date="2026-12-01T10:00:00+00:00")
        created = self._git(repo, "rev-parse", "HEAD")
        (repo / "CHANGELOG.md").write_text(first.replace("|---|---|\n| 2 | old two |", "|---|---|\n| 3 | new |\n| 2 | old two |", 1))
        self._git(repo, "commit", "-q", "-am", "A change with its row", date="2026-12-02T10:00:00+00:00")
        return repo, created, self._git(repo, "rev-parse", "HEAD")

    def test_changelog_row_commits(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo, created, later = self._changelog_repo(tmp)
            rows = build.changelog_row_commits(repo)
        self.assertEqual([sha for _, sha in rows], [later, None, None, None])
        self.assertEqual([key for key, _ in rows], ["3new", "2oldtwo", "1oldone", "1oldb"])

    def test_changelog_row_commits_name_the_merge_not_the_side_commit(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo, _, _ = self._changelog_repo(tmp)
            self._git(repo, "checkout", "-q", "-b", "side")
            text = (repo / "CHANGELOG.md").read_text()
            (repo / "CHANGELOG.md").write_text(text.replace("| 1 | old b |", "| 4 | from a branch |\n| 1 | old b |"))
            self._git(repo, "commit", "-q", "-am", "On the side", date="2026-12-03T09:00:00+00:00")
            self._git(repo, "checkout", "-q", "main")
            self._git(repo, "merge", "-q", "--no-ff", "-m", "Merge it", "side", date="2026-12-03T10:00:00+00:00")
            merge = self._git(repo, "rev-parse", "HEAD")
            rows = dict(build.changelog_row_commits(repo))
        self.assertEqual(rows["4fromabranch"], merge)

    def _changes_page(self, markdown: str) -> str:
        body, _, _ = build.convert_markdown(markdown)
        return body + f'<h2 id="{build.MERGES_ID}">Every merge</h2>' + "<table><thead><tr><th>Date</th></tr></thead><tbody><tr><td>x</td></tr></tbody></table>"

    def test_annotate_changelog_gives_each_row_its_own_commit(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo, _, later = self._changelog_repo(tmp)
            page = self._changes_page((repo / "CHANGELOG.md").read_text())
            out = build.annotate_changelog(page, build.changelog_row_commits(repo), self.HOME)
        head, tail = out.split(f'<h2 id="{build.MERGES_ID}"')
        self.assertEqual(head.count("<th>last changed</th>"), 2)
        rows = re.findall(r"<tr><td>.*?</tr>", head)
        self.assertEqual(len(rows), 4)
        self.assertIn("new", rows[0])
        self.assertIn(f'{self.HOME}/commit/{later}"><code>{later[:7]}</code>', rows[0])
        for r in rows[1:]:
            self.assertIn(">backfilled<", r)
        self.assertEqual(tail, page.split(f'<h2 id="{build.MERGES_ID}"')[1])

    def test_annotate_changelog_refuses_rows_that_dont_match(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo, _, _ = self._changelog_repo(tmp)
            rows = build.changelog_row_commits(repo)
            page = self._changes_page((repo / "CHANGELOG.md").read_text().replace("old two", "edited two"))
        with self.assertRaises(ValueError):
            build.annotate_changelog(page, rows, self.HOME)  # same count, other text
        with self.assertRaises(ValueError):
            build.annotate_changelog(page, rows[:-1], self.HOME)

    def test_fill_adds_the_commit_column_or_warns_and_still_fills(self) -> None:
        built = build.build_all()[build.MERGES_PAGE]
        with tempfile.TemporaryDirectory() as tmp:
            repo, _, _ = self._changelog_repo(tmp)  # four rows: not this repo's CHANGELOG.md
            page = Path(tmp) / "changes.html"
            page.write_text(built)
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                build.fill_merges(page, repo, self.HOME)
            text = page.read_text()
        self.assertIn("::warning::", out.getvalue())
        self.assertIn("A change with its row", text)
        self.assertNotIn("<th>last changed</th>", text)

    def test_limit_adds_older_paragraph(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = self._make_repo(tmp)
            out = build.render_merges(repo, self.HOME, limit=2)
        self.assertEqual(len(re.findall(r"<tr><td", out)), 2)
        self.assertIn(f'<a href="{self.HOME}/commits/main">', out.split("</table></div>")[1])

    def test_shallow_clone_raises(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = self._make_repo(tmp)
            clone = Path(tmp) / "clone"
            subprocess.run(
                ["git", "clone", "-q", "--depth", "1", f"file://{repo}", str(clone)],
                check=True,
                capture_output=True,
            )
            with self.assertRaisesRegex(RuntimeError, "shallow"):
                build.render_merges(clone, self.HOME)

    def test_not_a_repo_raises(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(RuntimeError):
                build.render_merges(Path(tmp), self.HOME)

    def test_built_page_has_markers_placeholder_and_toc(self) -> None:
        page = build.build_all()["changes.html"]
        self.assertEqual(page.count(build.MERGES_START), 1)
        self.assertEqual(page.count(build.MERGES_END), 1)
        self.assertIn("The list is written when the site is published", page)
        self.assertRegex(page, r'<li class="toc-2"><a href="#every-merge">Every merge</a></li>')
        self.assertIn('<h2 id="every-merge">Every merge</h2>', page)

    def test_fill_replaces_only_between_markers(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = self._make_repo(tmp)
            page = Path(tmp) / "changes.html"
            before, after = "<p>before</p>\n", "\n<p>after</p>\n"
            page.write_text(
                f"{before}{build.MERGES_START}\n<p>old</p>\n{build.MERGES_END}{after}", encoding="utf-8"
            )
            with contextlib.redirect_stdout(io.StringIO()):  # no changelog here: its warning
                build.fill_merges(page, repo, self.HOME)
            text = page.read_text(encoding="utf-8")
        self.assertTrue(text.startswith(before + build.MERGES_START))
        self.assertTrue(text.endswith(build.MERGES_END + after))
        self.assertNotIn("old", text)
        self.assertIn("Add c", text)

    def test_cli_exit_codes(self) -> None:
        import contextlib
        import io
        from unittest import mock

        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "changes.html").write_text("<p>no markers</p>", encoding="utf-8")
            err = io.StringIO()
            with mock.patch.object(build, "OUT_DIR", Path(tmp)), contextlib.redirect_stderr(err):
                self.assertEqual(build.main(["--merges"]), 1)
            self.assertIn("markers", err.getvalue())
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            build.main(["--merges", "--check"])


if __name__ == "__main__":
    unittest.main()
