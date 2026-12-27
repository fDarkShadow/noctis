#!/usr/bin/env python3
"""Sign-up Sheets mock for CVE-2024-6020 (reflected request URI on a public sheet).

vuln mode (SUS_MODE=vuln) rebuilds the sheet links like add_query_arg() in 2.2.12: parameter names are decoded and
printed raw. patched mode escapes them. SUS_VERSION overrides the readme version, SUS_REFLECT=0 hides the sheet
archive (version-only host).
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

VULN = os.environ.get("SUS_MODE", "patched") == "vuln"
VERSION = os.environ.get("SUS_VERSION", "2.2.12" if VULN else "2.2.13")
REFLECT = os.environ.get("SUS_REFLECT", "1") == "1"
CSS = "/wp-content/plugins/sign-up-sheets/css/style.css"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        query = parse_qsl(url.query, keep_blank_values=True)
        params = dict(query)
        if url.path == "/wp-content/plugins/sign-up-sheets/readme.txt":
            self._send(200, f"=== Sign-up Sheets ===\nStable tag: {VERSION}\n", "text/plain")
        elif url.path == "/" and params.get("post_type") == "dlssus_sheet" and REFLECT:
            self._send(200, '<body class="archive post-type-archive post-type-archive-dlssus_sheet">'
                            f'<link href="{CSS}?ver={VERSION}" rel="stylesheet">'
                            '<h2><a href="/?dlssus_sheet=bake-sale">Bake sale</a></h2></body>')
        elif url.path == "/" and params.get("dlssus_sheet") == "bake-sale" and REFLECT:
            pairs = "&#038;".join(
                f"{k if VULN else html.escape(k)}={html.escape(v)}" for k, v in query + [("task_id", "5")])
            self._send(200, f'<a href="/?{pairs}" class="fdsus-signup-cta">Sign up &raquo;</a>')
        else:
            self._send(404, "Not found", "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
