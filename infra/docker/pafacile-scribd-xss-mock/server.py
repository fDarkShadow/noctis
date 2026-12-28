#!/usr/bin/env python3
"""PAFacile 2.6.1 and ZD Scribd iPaper 1.0 reflected XSS (CVE-2025-23755, CVE-2025-23757).

MOCK_APP   pafacile (default) or scribd
MOCK_MODE  vuln (default), patched (values are HTML-encoded), absent (plugin not installed),
           blocked (scribd only: doc.php answers 403, readme.txt is served),
           echo (catch-all that prints the query without any product marker)
MOCK_PREFIX optional directory WordPress lives under
"""
import html
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

APP = os.environ.get("MOCK_APP", "pafacile")
MODE = os.environ.get("MOCK_MODE", "vuln")
PREFIX = os.environ.get("MOCK_PREFIX", "")
PAGES = ["/pagina-determine/", "/pagina-ordinanze/"]
README = {
    "pafacile": "=== PAFacile ===\nContributors: noctis\nStable tag: 2.6.1\n",
    "scribd": "=== ZD Scribd iPaper ===\nContributors: noctis\nStable tag: trunk\n",
}
SLUG = {"pafacile": "pafacile", "scribd": "zd-scribd-ipaper"}


def slashed(value):
    """WordPress adds slashes to request data."""
    return value.replace("\\", "\\\\").replace('"', '\\"').replace("'", "\\'")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        query = {k: v[0] for k, v in parse_qs(url.query, keep_blank_values=True).items()}
        if MODE == "echo":
            return self._send(200, "<html>" + " ".join(slashed(v) for v in query.values()) + "</html>")
        if MODE == "absent" or not url.path.startswith(PREFIX + "/"):
            return self._send(404, "Not found", "text/plain")
        path = url.path[len(PREFIX):]
        if path == f"/wp-content/plugins/{SLUG[APP]}/readme.txt":
            return self._send(200, README[APP], "text/plain")
        if APP == "scribd":
            return self.viewer(path, query)
        return self.wordpress(path, query)

    def shown(self, value):
        return html.escape(value) if MODE == "patched" else slashed(value)

    def viewer(self, path, query):
        if path != "/wp-content/plugins/zd-scribd-ipaper/doc.php":
            return self._send(404, "Not found", "text/plain")
        if MODE == "blocked":
            return self._send(403, "Forbidden", "text/plain")
        self._send(200, "<html><head><title>Private Document</title></head>\n"
                   '<div id="zdscribdid" class="scribd"><a href="">ZD Scribd iPaper</a></div>\n'
                   "<script type=\"text/javascript\">\n"
                   f"zdscribdjs.addParam('title', '{self.shown(query.get('title', ''))}');\n"
                   "</script></html>\n")

    def wordpress(self, path, query):
        if query.get("rest_route") == "/wp/v2/pages":
            host = self.headers.get("Host", "localhost")
            links = [{"link": f"http://{host}{PREFIX}{p}"} for p in PAGES]
            return self._send(200, json.dumps(links).replace("/", "\\/"), "application/json")
        if path not in PAGES:
            return self._send(404, "Not found", "text/plain")
        # Only the second page holds a form, as with a page using the list view first.
        form = ""
        if path == PAGES[1]:
            form = ('<form method="get" class="ordinanze"><input type="text" name="numero" '
                    f'value="{self.shown(query.get("numero", ""))}" /></form>')
        self._send(200, f"<html><head><!-- PAFacile Header Template --></head><body>{form}</body></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
