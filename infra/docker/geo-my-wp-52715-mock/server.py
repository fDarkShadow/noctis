#!/usr/bin/env python3
"""GEO my WordPress search form mock (CVE-2026-52715).

GEOMYWP_MODE:
  vuln     the nelatlng boundary is evaluated: a false condition empties the results
  patched  an invalid boundary is ignored, both searches list the same results
  empty    a vulnerable plugin whose site has no geotagged content
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("GEOMYWP_MODE", "patched")

FORM = ('<form class="gmw-form" name="gmw_form" action="" method="get" data-id="3" data-prefix="pt">'
        '<input type="hidden" name="form" value="3"/><input type="hidden" name="action" value="fs"/></form>')


def results(found):
    inner = "<article>Cafe Geo</article>" if found else '<div class="gmw-no-results">No results found</div>'
    return f'<div class="gmw-results-wrapper gmw-template-responsive-2" data-id="3">{inner}</div>'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=UTF-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        if url.path == "/":
            self._send(200, '<html><body><a href="/find/">Find a location</a></body></html>')
        elif url.path == "/find/":
            query = parse_qs(url.query)
            found = MODE != "empty"
            if MODE == "vuln" and "7331=7332" in query.get("nelatlng", [""])[0]:
                found = False
            self._send(200, f"<html><body>{FORM}{results(found)}</body></html>")
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
