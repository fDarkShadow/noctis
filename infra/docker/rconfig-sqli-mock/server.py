#!/usr/bin/env python3
"""Mock rConfig 3.9.4 — searchField SQL injections (CVE-2020-10546..10549).

Four list pages take a `searchField` GET parameter that rConfig <= 3.9.4 puts
verbatim into `... WHERE <searchColumn> LIKE '%<searchField>%'`.

Vuln mode: a searchField that closes the string and appends
`union select (select concat(0x<hex>,<A>*<B>) limit 0,1)<,NULL…> -- ` with the
right column count for that page is "executed": the page renders a row whose
first cell is the hex-decoded literal followed by A*B, like MySQL would. A
wrong column count yields the MySQL "different number of columns" error.
Patched mode (3.9.5, escaped input): the same pages echo the HTML-escaped
search term in a "no results" message — the raw payload (hex literal, A*B)
is reflected but never evaluated, so a reflection-only check would misfire.
"""
import html
import os
import re
from urllib.parse import urlsplit, parse_qs
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN_MODE = os.environ.get("RCONFIG_MODE", "patched") == "vuln"

# page -> number of columns the page's SELECT returns
PAGES = {
    "/compliancepolicies.inc.php": 3,
    "/compliancepolicyelements.inc.php": 5,
    "/devices.inc.php": 10,
    "/snippets.inc.php": 4,
}

UNION_RE = re.compile(
    r"'\s+union\s+select\s+\(select\s+concat\(0x([0-9a-f]+),(\d+)\*(\d+)\)"
    r"\s+limit\s+0,1\)((?:,null)*)\s+--\s",
    re.IGNORECASE,
)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _page(self, rows):
        return "<table class=\"tableSimple\">\n" + "".join(
            f"<tr><td><input type=\"checkbox\" id=\"{r}\"/></td><td>{r}</td></tr>\n" for r in rows
        ) + "</table>\n"

    def do_GET(self):
        parts = urlsplit(self.path)
        ncols = PAGES.get(parts.path)
        if ncols is None:
            self._send(404, "Not Found")
            return
        # keep_blank_values + '+' -> ' ' decoding, as PHP does for $_GET
        qs = parse_qs(parts.query, keep_blank_values=True)
        term = qs.get("searchField", [""])[0]
        if not VULN_MODE:
            self._send(200, f"<div>No results found for '{html.escape(term)}'</div>\n")
            return
        m = UNION_RE.search(term)
        if not m:
            self._send(200, self._page([]))
            return
        if 1 + m.group(4).count(",") != ncols:
            self._send(200, "The used SELECT statements have a different number of columns")
            return
        try:
            lit = bytes.fromhex(m.group(1)).decode("latin-1")
        except ValueError:
            self._send(200, "You have an error in your SQL syntax")
            return
        self._send(200, self._page([lit + str(int(m.group(2)) * int(m.group(3)))]))

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
