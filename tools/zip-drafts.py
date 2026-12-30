#!/usr/bin/env python3
"""Writes docs/CONNECT.md and docs/SWAP.md into a zcash/zips checkout as draft
ZIPs, or checks that the drafts there are current.

    tools/zip-drafts.py write ZIPS    write ZIPS/zips/draft-*.md
    tools/zip-drafts.py check ZIPS    exit 1, with a diff, unless they match

A draft is its source with only these link targets changed, so that each
resolves inside the zips repository:

    (https://zips.z.cash/zip-NNNN)  ->  (zip-NNNN.rst) or (zip-NNNN.md),
                                        whichever ZIPS/zips holds
    (CONNECT.md), (SWAP.md)         ->  (draft-<owner>-<slug>.md)
    (#some-heading)                 ->  (#someheading)

GitHub joins the words of a heading's anchor with hyphens; multimarkdown, which
renders the ZIPs, joins them with nothing.

A ZIP link with no file in ZIPS/zips, a zips.z.cash URL left in a draft, or an
anchor that is no heading of its document is an error. Only headings of ASCII
letters, digits and spaces can be linked: the two rules are known to agree
with the renderers for those.
"""
import difflib
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DRAFTS = {
    "CONNECT.md": "draft-keerthi-chandan-zeconnect.md",
    "SWAP.md": "draft-keerthi-chandan-zeconnect-swaps.md",
}
ZIP_LINK = re.compile(r"\]\(https://zips\.z\.cash/(zip-\d{4})\)")
DOC_LINK = re.compile(r"\]\((CONNECT\.md|SWAP\.md)\)")
ANCHOR_LINK = re.compile(r"\]\(#([^)]*)\)")
HEADING = re.compile(r"^#+ +([A-Za-z0-9 ]+?) *$", re.M)
FENCE = re.compile(r"^```.*?^```", re.M | re.S)


def draft(src, zips_dir):
    def zip_target(m):
        for ext in (".rst", ".md"):
            if os.path.isfile(os.path.join(zips_dir, m.group(1) + ext)):
                return "](" + m.group(1) + ext + ")"
        raise SystemExit("no %s.rst or %s.md in %s" % (m.group(1), m.group(1), zips_dir))

    headings = [h.lower() for h in HEADING.findall(FENCE.sub("", src))]
    anchors = {h.replace(" ", "-"): h.replace(" ", "") for h in headings}

    def anchor_target(m):
        if m.group(1) not in anchors:
            raise SystemExit("#%s is no heading that can be linked" % m.group(1))
        return "](#" + anchors[m.group(1)] + ")"

    out = ZIP_LINK.sub(zip_target, src)
    out = ANCHOR_LINK.sub(anchor_target, out)
    out = DOC_LINK.sub(lambda m: "](" + DRAFTS[m.group(1)] + ")", out)
    if "zips.z.cash" in out:
        raise SystemExit("a zips.z.cash URL is left outside a ZIP link")
    return out


def main(argv):
    if len(argv) != 3 or argv[1] not in ("write", "check"):
        sys.stderr.write(__doc__)
        return 2
    zips_dir = os.path.join(argv[2], "zips")
    if not os.path.isfile(os.path.join(zips_dir, "zip-0000.rst")):
        raise SystemExit("%s is not a zcash/zips checkout" % argv[2])
    wanted = []
    for name, target in DRAFTS.items():
        with open(os.path.join(ROOT, "docs", name), encoding="utf-8") as f:
            wanted.append((name, os.path.join(zips_dir, target), draft(f.read(), zips_dir)))
    stale = 0
    for name, path, want in wanted:
        if argv[1] == "write":
            with open(path, "w", encoding="utf-8", newline="") as f:
                f.write(want)
            print("wrote", path)
            continue
        have = open(path, encoding="utf-8").read() if os.path.isfile(path) else ""
        if have == want:
            print("current", path)
        else:
            stale += 1
            print("STALE", path)
            sys.stdout.writelines(difflib.unified_diff(
                have.splitlines(True), want.splitlines(True), path, "docs/" + name))
    return 1 if stale else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
