#!/usr/bin/env python3
"""Check that every difference between CIP-0179-updated.md and the original CIP-179 v5 text
lies inside a blue-marked region.

Usage:
    python3 check_cip_diff.py [UPDATED.md [ORIGINAL.md]]
(defaults: <repo>/CIP-0179-updated.md and <repo>/docs/references/CIP-0179-v5/README.md)

Method: undo the marked changes and require the result to equal the original.
  * remove every block from a line `<div style="color:blue">` to its closing `</div>` line;
  * restore deletions `<span style="color:blue"><del>X</del></span>` -> X;
  * remove every other `<span style="color:blue">...</span>` with its content (nesting-aware);
  * turn `<pre><code class="language-L">...</code></pre>` back into a fenced block: lines that
    were a single blue span are dropped, HTML entities are unescaped;
  * drop lines left as a bare list marker (`- `, `- [ ] `, `14. `) or a table row of empty cells;
  * collapse runs of blank lines (insertions leave extra blank lines behind).
Anything else that differs is an unmarked change and is printed as a unified diff.
Exit status 0 iff the reconstruction equals the original.
"""

import difflib
import html
import pathlib
import re
import sys

REPO = pathlib.Path(__file__).resolve().parents[3]
OPEN_SPAN = '<span style="color:blue">'
OPEN_DIV = '<div style="color:blue">'


def strip_spans(line: str) -> str:
    """Remove blue spans (and their content), honouring nested <span> elements."""
    line = re.sub(r'<span style="color:blue"><del>(.*?)</del></span>', r"\1", line)
    while True:
        i = line.find(OPEN_SPAN)
        if i < 0:
            return line
        depth, j = 0, i
        while True:
            nxt_open = line.find("<span", j + 1)
            nxt_close = line.find("</span>", j + 1)
            if nxt_close < 0:
                raise ValueError("unclosed blue span: " + line[i:i + 80])
            if 0 <= nxt_open < nxt_close:
                depth, j = depth + 1, nxt_open
            elif depth:
                depth, j = depth - 1, nxt_close
            else:
                line = line[:i] + line[nxt_close + len("</span>"):]
                break


def reconstruct(updated: str):
    out, stats = [], {"blue_divs": 0, "blue_spans": updated.count(OPEN_SPAN), "pre_blocks": 0}
    lines = updated.split("\n")
    i = 0
    while i < len(lines):
        line = lines[i]
        if line.strip() == OPEN_DIV:
            stats["blue_divs"] += 1
            j = i + 1
            while lines[j].strip() != "</div>":
                if lines[j].strip().startswith("<div"):
                    raise ValueError("nested div inside a blue div at line %d" % (j + 1))
                j += 1
            i = j + 1
            continue
        m = re.match(r'^<pre><code(?: class="language-([\w-]+)")?>(.*)$', line)
        if m:
            stats["pre_blocks"] += 1
            out.append("```" + (m.group(1) or ""))
            body = [m.group(2)] if m.group(2) else []
            i += 1
            while not lines[i].startswith("</code></pre>"):
                body.append(lines[i])
                i += 1
            for b in body:
                s = b.strip()
                if s.startswith(OPEN_SPAN) and s.endswith("</span>") and strip_spans(b).strip() == "":
                    continue  # a whole inserted line
                out.append(html.unescape(strip_spans(b)))
            out.append("```")
            i += 1
            continue
        if OPEN_SPAN in line:
            stripped = strip_spans(line)
            if re.fullmatch(r"\s*(?:[-*+]|\d+\.)\s*(?:\[[ xX]\])?\s*", stripped) and stripped.strip():
                i += 1
                continue  # an inserted list item
            if re.fullmatch(r"\s*\|(?:\s*\|)+\s*", stripped):
                i += 1
                continue  # an inserted table row
            line = stripped
        out.append(line)
        i += 1
    return "\n".join(out), stats


def normalize(text: str) -> str:
    return re.sub(r"\n[ \t]*\n(?:[ \t]*\n)+", "\n\n", text)


def main():
    updated_path = pathlib.Path(sys.argv[1]) if len(sys.argv) > 1 else REPO / "CIP-0179-updated.md"
    original_path = pathlib.Path(sys.argv[2]) if len(sys.argv) > 2 else REPO / "docs/references/CIP-0179-v5/README.md"
    updated = updated_path.read_text(encoding="utf-8")
    original = original_path.read_text(encoding="utf-8")
    rebuilt, stats = reconstruct(updated)
    a, b = normalize(original), normalize(rebuilt)
    print("updated : %s (%d lines)" % (updated_path, updated.count("\n")))
    print("original: %s (%d lines)" % (original_path, original.count("\n")))
    print("blue divs: %(blue_divs)d, blue spans: %(blue_spans)d, converted <pre> blocks: %(pre_blocks)d" % stats)
    if a == b:
        print("OK: removing the blue-marked regions restores the original text exactly "
              "(blank-line runs collapsed); every difference is marked.")
        return 0
    sys.stdout.writelines(difflib.unified_diff(
        a.splitlines(True), b.splitlines(True), "original", "updated-with-blue-removed", n=1))
    print("\nFAIL: the differences above are outside blue-marked regions.")
    return 1


if __name__ == "__main__":
    sys.exit(main())
