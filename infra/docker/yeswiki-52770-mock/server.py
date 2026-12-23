#!/usr/bin/env python3
"""YesWiki mock (CVE-2026-52770, SQL injection in the public Bazar entry API).

YESWIKI52770_MODE: vuln (doryphore 4.6.5), patched (4.6.6, non-numeric filter values match nothing).
YESWIKI52770_VARIANT: empty (no entry can answer, only the stylesheet release is left) or other (a
different product that answers the same page to every request).
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("YESWIKI52770_MODE", "patched") == "vuln"
VARIANT = os.environ.get("YESWIKI52770_VARIANT", "")
RELEASE = "4.6.5" if VULN else "4.6.6"
FILTER = re.compile(r"^bf_latitude\.latitude>1000 OR (\d+)\*(\d+)=(\d+)$")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, body, ctype="text/html; charset=UTF-8"):
        body = body.encode()
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        query = urlsplit(self.path).query
        if VARIANT == "other":
            self._send('[{"id_typeannonce":"1","title":"Same list for every request"}]', "application/json")
        elif query.startswith("api/entries/json"):
            value = parse_qs(query).get("query", [""])[0]
            match = FILTER.match(value)
            hit = VULN and VARIANT != "empty" and match and int(match[1]) * int(match[2]) == int(match[3])
            entry = '[{"bf_titre":"Lovelace Ada","bf_latitude":"48.8566969","id_typeannonce":"1"}]'
            self._send(entry if hit else "{}", "application/json")
        else:
            self._send(f'<!doctype html><html><head><link rel="stylesheet" '
                       f'href="/styles/yeswiki-base.css?v={RELEASE}" ></head><body>YesWiki</body></html>')


if __name__ == "__main__":
    serve(Handler, HTTPServer)
