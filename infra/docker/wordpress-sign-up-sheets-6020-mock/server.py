#!/usr/bin/env python3
"""Sign-up Sheets mock for CVE-2024-6020 (reflected request URI on a public sheet).

vuln mode (SUS_MODE=vuln) rebuilds the sheet links like add_query_arg() in 2.2.12: parameter names are decoded and
printed raw. patched mode escapes them. SUS_VERSION overrides the readme version, SUS_REFLECT=0 hides the sheet
archive and feed (version-only host). SUS_README=0 removes the readme, SUS_ESCAPE=1 escapes the sheet links
on a vulnerable version, SUS_SLUG serves pretty permalinks under that sheet slug, SUS_FEED_ONLY=1 keeps the
sheet out of the archive, SUS_FOREIGN=1 adds a third-party footer link that prints the request URI raw.
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

VULN = os.environ.get("SUS_MODE", "patched") == "vuln"
VERSION = os.environ.get("SUS_VERSION", "2.2.12" if VULN else "2.2.13")
REFLECT = os.environ.get("SUS_REFLECT", "1") == "1"
README = os.environ.get("SUS_README", "1") == "1"
ESCAPE = not VULN or os.environ.get("SUS_ESCAPE") == "1"
SLUG = os.environ.get("SUS_SLUG", "")
SHEET = f"/{SLUG}/bake-sale/" if SLUG else "/?dlssus_sheet=bake-sale"
FEED_ONLY = os.environ.get("SUS_FEED_ONLY") == "1"
FOREIGN = os.environ.get("SUS_FOREIGN") == "1"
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
        sheet_page = url.path == SHEET if SLUG else url.path == "/" and params.get("dlssus_sheet") == "bake-sale"
        if url.path == "/wp-content/plugins/sign-up-sheets/readme.txt" and README:
            self._send(200, f"=== Sign-up Sheets ===\nStable tag: {VERSION}\n", "text/plain")
        elif url.path == "/" and params.get("feed") == "rss2" and REFLECT:
            self._send(200, f'<rss version="2.0"><channel><link>http://127.0.0.1/</link>'
                            f"<item><title>Bake sale</title><link>http://127.0.0.1{SHEET}</link></item></channel></rss>",
                       "application/rss+xml")
        elif url.path == "/" and params.get("post_type") == "dlssus_sheet" and REFLECT:
            link = "" if FEED_ONLY else f'<h2><a href="http://127.0.0.1{SHEET}">Bake sale</a></h2>'
            self._send(200, '<body class="archive post-type-archive post-type-archive-dlssus_sheet">'
                            f'<link href="{CSS}?ver={VERSION}" rel="stylesheet">{link}</body>')
        elif sheet_page and REFLECT:
            def href(pairs, raw):
                joined = "&#038;".join(f"{k if raw else html.escape(k)}={html.escape(v)}" for k, v in pairs)
                return f"{url.path}?{joined}"
            page = f'<a href="{href(query + [("task_id", "5")], not ESCAPE)}" class="fdsus-signup-cta">Sign up</a>'
            if FOREIGN:
                page += f'<footer><a href="{href(query + [("lang", "fr")], True)}">Francais</a></footer>'
            self._send(200, page)
        else:
            self._send(404, "Not found", "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
