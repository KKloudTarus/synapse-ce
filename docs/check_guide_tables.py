"""Fail the guide build when Markdown rows fall out of a reference table."""

from collections import Counter
from html.parser import HTMLParser
import re

from mkdocs.exceptions import PluginError


class ReferenceRows(HTMLParser):
    def __init__(self):
        super().__init__()
        self.keys = Counter()
        self.cells = []

    def handle_starttag(self, tag, attrs):
        if tag == "tr":
            self.cells = []
        elif tag == "td":
            self.cells.append("")

    def handle_data(self, data):
        if self.cells:
            self.cells[-1] += data

    def handle_endtag(self, tag):
        if tag != "tr":
            return
        if len(self.cells) == 3:
            key = re.match(r"[\w.]+", self.cells[0].strip())
            if key:
                self.keys[key[0]] += 1
        self.cells = []


def on_page_content(html, *, page, **kwargs):
    if page.file.src_uri not in {"configuration.md", "schemas/events/README.md"}:
        return
    # Configuration also has four-column metric tables, with lowercase keys.
    names = r"SYNAPSE_[A-Z0-9_]+" if page.file.src_uri == "configuration.md" else r"[\w.]+"
    expected = Counter(re.findall(rf"^\|\s*`({names})`", page.markdown, re.MULTILINE))
    rows = ReferenceRows()
    rows.feed(html)
    rows.close()
    missing = expected - rows.keys
    if not expected or missing:
        keys = ", ".join(missing) or "no keys found"
        raise PluginError(f"{page.file.src_uri} is missing three-cell reference rows: {keys}")
