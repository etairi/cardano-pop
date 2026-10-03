#!/usr/bin/env python3
"""Check the links and the rendering of CIP-0179-updated.md / CIP-0179-updated.html.

Usage:
    python3 check_links.py [REPO_DIR]

Markdown (GitHub semantics): every `](#fragment)` link must match a heading slug (GitHub's
algorithm: lower-case, drop punctuation except '-' and '_', spaces to '-', '-1', '-2', ... for
duplicates) or an explicit `<a id="...">`. Relative file links must exist; links that are
already broken in the original CIP-179 text are reported but not counted as failures.
HTML (as rendered by pandoc): every href="#x" must have an element with id="x"; every
inline style="color:blue" of the Markdown must survive; the converted CDDL block and every
fenced block must appear as <pre>; no Markdown syntax may leak into the text of blue blocks.
Exit status 0 iff every check passes.
"""

import collections
import html.parser
import pathlib
import re
import sys

REPO = pathlib.Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else pathlib.Path(__file__).resolve().parents[3]
MD = REPO / "CIP-0179-updated.md"
HTML = REPO / "CIP-0179-updated.html"
ORIGINAL = REPO / "docs/references/CIP-0179-v5/README.md"
failures = []


def check(name, cond, detail=""):
    print(("PASS " if cond else "FAIL ") + name + (("  " + detail) if detail and not cond else ""))
    if not cond:
        failures.append(name)


def outside_code(md):
    """Yield (line_no, line) outside fenced blocks and <pre> blocks."""
    fence = pre = False
    for no, line in enumerate(md.split("\n"), 1):
        if line.startswith("```"):
            fence = not fence
            continue
        if line.startswith("<pre"):
            pre = True
        if not fence and not pre:
            yield no, line
        if "</pre>" in line:
            pre = False


def github_slug(text, seen):
    text = re.sub(r"<[^>]+>", "", text)  # tags vanish, their text stays
    text = re.sub(r"\[([^\]]*)\]\([^)]*\)", r"\1", text)  # [text](url) -> text
    text = text.replace("`", "").replace("*", "")
    slug = re.sub(r"[^\w\- ]", "", text.strip().lower()).replace(" ", "-")
    n = seen[slug]
    seen[slug] += 1
    return slug if n == 0 else "%s-%d" % (slug, n)


def original_anchors():
    """GitHub heading slugs of the original CIP-179 text: links into it must keep working."""
    seen, slugs = collections.Counter(), []
    for _, line in outside_code(ORIGINAL.read_text(encoding="utf-8")):
        m = re.match(r"^(#{1,6})\s+(.*)$", line)
        if m:
            slugs.append(github_slug(m.group(2), seen))
    return slugs


def markdown_checks():
    md = MD.read_text(encoding="utf-8")
    seen, ids = collections.Counter(), set()
    for _, line in outside_code(md):
        m = re.match(r"^(#{1,6})\s+(.*)$", line)
        if m:
            ids.add(github_slug(m.group(2), seen))
        ids.update(re.findall(r'<a id="([^"]+)"', line))
    frag_links, file_links = [], []
    for no, line in outside_code(md):
        for target in re.findall(r"\]\(([^)\s]+)\)", line):
            (frag_links if target.startswith("#") else file_links).append((no, target))
    bad = [(no, t) for no, t in frag_links if t[1:] not in ids]
    check("markdown: %d internal links resolve to heading slugs or explicit anchors" % len(frag_links),
          not bad, str(bad))
    lost = [s for s in original_anchors() if s not in ids]
    check("markdown: all %d heading anchors of the original CIP-179 text still resolve" % len(original_anchors()),
          not lost, str(lost))
    original_links = set(re.findall(r"\]\(([^)\s]+)\)", ORIGINAL.read_text(encoding="utf-8")))
    broken_new, broken_old = [], []
    for no, t in file_links:
        if re.match(r"^[a-z]+:", t):
            continue  # http(s), mailto: not checked offline
        path = (MD.parent / t.split("#")[0]).resolve()
        if not path.exists():
            (broken_old if t in original_links else broken_new).append((no, t))
    check("markdown: relative file links added by the amendment exist", not broken_new, str(broken_new))
    for no, t in broken_old:
        print("NOTE pre-existing broken link from the original CIP-179 text (line %d): %s" % (no, t))
    return md


class Collector(html.parser.HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.ids, self.hrefs, self.styles = set(), [], 0
        self.pre_classes, self.stack, self.blue_text = [], [], []
        self.blue_depth = 0

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if "id" in a:
            self.ids.add(a["id"])
        if tag == "a" and "href" in a:
            self.hrefs.append(a["href"])
        blue = a.get("style") == "color:blue"
        self.styles += blue
        if tag == "code" and self.stack and self.stack[-1][0] == "pre":
            self.pre_classes.append(a.get("class", ""))
        if tag not in ("br", "img", "input", "meta", "link", "hr"):
            self.stack.append((tag, blue))
            self.blue_depth += blue

    def handle_endtag(self, tag):
        while self.stack:
            t, blue = self.stack.pop()
            self.blue_depth -= blue
            if t == tag:
                break

    def handle_data(self, data):
        in_code = any(t in ("code", "pre") for t, _ in self.stack)
        if self.blue_depth and not in_code:
            self.blue_text.append(data)


def html_checks(md):
    page = HTML.read_text(encoding="utf-8")
    c = Collector()
    c.feed(page)
    frag = [h for h in c.hrefs if h.startswith("#")]
    bad = sorted({h for h in frag if h[1:] not in c.ids})
    check("html: %d internal links resolve to element ids" % len(frag), not bad, str(bad))
    lost = [s for s in original_anchors() if s not in c.ids]
    check("html: all %d heading anchors of the original CIP-179 text exist as ids" % len(original_anchors()),
          not lost, str(lost))
    expected = md.count('style="color:blue"')
    check("html: all %d inline style=\"color:blue\" marks survive" % expected, c.styles == expected,
          "html has %d" % c.styles)
    fences = sum(1 for line in md.split("\n") if line.startswith("```")) // 2
    pres = page.count("<pre")
    check("html: %d fenced blocks + 1 converted CDDL block render as <pre>" % fences, pres == fences + 1,
          "found %d <pre>" % pres)
    m = re.search(r'<pre><code class="language-cddl">(.*?)</code></pre>', page, re.S)
    md_pre = re.search(r'<pre><code class="language-cddl">(.*?)</code></pre>', md, re.S)
    check("html: CDDL <pre> keeps its blue spans and escaped '=>'",
          bool(m) and bool(md_pre) and "=&gt;" in m.group(1)
          and m.group(1).count('<span style="color:blue">') == md_pre.group(1).count('<span style="color:blue">'))
    leaked = [t for t in c.blue_text if re.search(r"\*\*|\]\(#|^#{2,} ", t)]
    check("html: no raw Markdown inside blue blocks", not leaked, str(leaked[:3]))
    check("html: page title and CIP header table",
          "<title>CIP-0179: On-Chain Surveys and Polls</title>" in page and 'class="cip-header"' in page)
    for t in re.findall(r'href="([^"#:]+)(?:#[^"]*)?"', page):
        if not (HTML.parent / t).exists() and t not in ("./cip-179-vs-cip-191.md",):
            check("html: relative file link %s exists" % t, False)


def main():
    md = markdown_checks()
    if HTML.exists():
        html_checks(md)
    else:
        check("html: %s exists" % HTML.name, False)
    print("\n%d failure(s)" % len(failures))
    sys.exit(1 if failures else 0)


if __name__ == "__main__":
    main()
