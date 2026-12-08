#!/usr/bin/env python3
"""Tests for scripts/site/build.py and link integrity across site/."""

from __future__ import annotations

import html
import os
import posixpath
import re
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
            '[agents.assistant.grants."git.fetch"]\n'
            'scope = { repos = ["org/repo"], count = 42, ok = true } # note\n'
        )
        out = self._assert_roundtrip(src, "toml")
        self.assertIn('<span class="hl-section">[agents.assistant.grants."git.fetch"]</span>', out)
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
                article_pos = out.find('<article class="doc">')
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
                    target = (SITE_DIR / joined).resolve()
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


if __name__ == "__main__":
    unittest.main()
