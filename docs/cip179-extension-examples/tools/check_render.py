#!/usr/bin/env python3
"""Check the computed rendering of CIP-0179-updated.html in headless Chrome.

Usage:
    python3 check_render.py [--require] [--chrome PATH] [HTML]
(default HTML: <repo>/CIP-0179-updated.html)

check_links.py counts the inline `style="color:blue"` marks; this script checks what a browser
actually shows. It loads a copy of the page with a small probe script appended, three times:
  * light colour scheme, 1280 px wide: every element inside a blue-marked element that has text
    of its own computes to the same colour as its blue ancestor, rgb(0, 0, 255);
  * dark colour scheme: the same, with the lighter blue of cip.css, rgb(140, 180, 255);
  * 500 px wide: every blue-marked block starts inside the viewport (its margin bar is visible)
    and the page does not scroll horizontally.
A browser computes these values from all style sheets at once, which a static check cannot do
(pandoc's default CSS, for example, gives blockquotes a grey colour of their own).

Chrome runs headless with a throw-away profile in a temporary directory, which is deleted
afterwards. Without Chrome the script prints SKIP and exits 0, or exits 2 with --require.
Exit status 0 iff every check passes.
"""

import argparse
import json
import os
import pathlib
import re
import select
import shutil
import signal
import subprocess
import sys
import tempfile
import time

REPO = pathlib.Path(__file__).resolve().parents[3]
LIGHT_BLUE, DARK_BLUE = "rgb(0, 0, 255)", "rgb(140, 180, 255)"
CANDIDATES = [
    "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
    "/Applications/Chromium.app/Contents/MacOS/Chromium",
    "google-chrome", "google-chrome-stable", "chromium", "chromium-browser",
]

# Appended to the page; writes its findings as JSON into <pre id="render-check">.
PROBE = """
<script>
(function () {
  var color = function (el) { return getComputedStyle(el).color; };
  var roots = Array.prototype.slice.call(document.querySelectorAll('[style*="color:blue"]'));
  var bad = [], checked = 0;
  roots.forEach(function (root) {
    var want = color(root);
    [root].concat(Array.prototype.slice.call(root.querySelectorAll('*'))).forEach(function (el) {
      var ownText = Array.prototype.some.call(el.childNodes, function (n) {
        return n.nodeType === 3 && n.textContent.trim() !== '';
      });
      if (!ownText) { return; }
      checked += 1;
      if (color(el) !== want) {
        bad.push({tag: el.tagName, got: color(el), want: want,
                  text: el.textContent.trim().slice(0, 60)});
      }
    });
  });
  var offscreen = [];
  roots.forEach(function (root) {
    if (root.tagName === 'DIV' && root.getBoundingClientRect().left < 0) {
      offscreen.push({left: root.getBoundingClientRect().left,
                      text: root.textContent.trim().slice(0, 60)});
    }
  });
  var out = {roots: roots.length, checked: checked, bad: bad, offscreen: offscreen,
             rootColors: Array.from(new Set(roots.map(color))),
             width: window.innerWidth, scrollWidth: document.documentElement.scrollWidth};
  var pre = document.createElement('pre');
  pre.id = 'render-check';
  pre.textContent = JSON.stringify(out);
  document.body.appendChild(pre);
})();
</script>
"""

failures = []


def check(name, cond, detail=""):
    print(("PASS " if cond else "FAIL ") + name + (("  " + detail) if detail and not cond else ""))
    if not cond:
        failures.append(name)


def find_chrome(explicit):
    for c in ([explicit] if explicit else []) + [os.environ.get("CHROME", "")] + CANDIDATES:
        if c and (pathlib.Path(c).is_file() or shutil.which(c)):
            return shutil.which(c) or c
    return None


def dump_dom(args, timeout=120):
    """Run Chrome with --dump-dom and return the DOM. Chrome prints the DOM promptly but does not
    always exit afterwards (seen with Chrome 153 on macOS in a sandboxed shell), so the output is
    read until `</html>` and Chrome's whole process group is then killed."""
    proc = subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                            start_new_session=True)
    out, deadline = b"", time.monotonic() + timeout
    try:
        while b"</html>" not in out and time.monotonic() < deadline:
            ready, _, _ = select.select([proc.stdout], [], [], max(0.0, deadline - time.monotonic()))
            if not ready:
                break
            chunk = os.read(proc.stdout.fileno(), 1 << 16)
            if not chunk:
                break
            out += chunk
    finally:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        proc.wait()
        proc.stdout.close()
    return out.decode("utf-8", "replace")


def run(chrome, page, tmp, width, dark):
    args = [chrome, "--headless=new", "--disable-gpu", "--no-first-run", "--no-default-browser-check",
            "--user-data-dir=" + str(tmp / ("profile-%d-%d" % (width, dark))),
            "--window-size=%d,1600" % width, "--dump-dom"]
    if dark:
        args.append("--blink-settings=preferredColorScheme=0")  # Blink: 0 = dark, 1 = light
    dom = dump_dom(args + [page.as_uri()])
    m = re.search(r'<pre id="render-check">(.*?)</pre>', dom, re.S)
    if not m:
        raise RuntimeError("probe output missing (width %d, dark %s)" % (width, dark))
    return json.loads(m.group(1).replace("&quot;", '"').replace("&lt;", "<").replace("&gt;", ">")
                      .replace("&amp;", "&"))


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("html", nargs="?", default=str(REPO / "CIP-0179-updated.html"))
    ap.add_argument("--chrome", help="path of the Chrome or Chromium binary (default: search)")
    ap.add_argument("--require", action="store_true", help="fail (exit 2) if no browser is found")
    args = ap.parse_args()
    chrome = find_chrome(args.chrome)
    if not chrome:
        print("SKIP no Chrome/Chromium found (set CHROME or pass --chrome)")
        return 2 if args.require else 0
    html = pathlib.Path(args.html).read_text(encoding="utf-8")
    if "</body>" not in html:
        check("html has a </body> element", False)
        return 1
    with tempfile.TemporaryDirectory(prefix="cip179-render-") as d:
        tmp = pathlib.Path(d)
        page = tmp / "page.html"
        page.write_text(html.replace("</body>", PROBE + "</body>", 1), encoding="utf-8")
        light = run(chrome, page, tmp, 1280, False)
        dark = run(chrome, page, tmp, 1280, True)
        narrow = run(chrome, page, tmp, 500, False)
    for name, r, blue in (("light", light, LIGHT_BLUE), ("dark", dark, DARK_BLUE)):
        check("%s: %d blue-marked elements compute to %s" % (name, r["roots"], blue),
              r["roots"] > 0 and r["rootColors"] == [blue], str(r["rootColors"]))
        check("%s: all %d text-bearing elements inside them render in the same blue" % (name, r["checked"]),
              r["checked"] > 0 and not r["bad"], json.dumps(r["bad"][:5]))
    check("500 px: viewport is %d px" % narrow["width"], narrow["width"] == 500)
    check("500 px: every blue block starts on screen (margin bar visible)", not narrow["offscreen"],
          json.dumps(narrow["offscreen"][:5]))
    check("500 px: no horizontal page scroll", narrow["scrollWidth"] <= narrow["width"],
          "scrollWidth %d" % narrow["scrollWidth"])
    print("\n%d failure(s)" % len(failures))
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
