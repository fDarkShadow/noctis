#!/usr/bin/env python3
"""XooDigital mock. MOCK_MODE: vuln | patched | reflect (echoes input) | other (another site)."""
import html
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("MOCK_MODE", "patched")
HOME = '<html><title>XooDigital by XooScripts</title><form action="results.php"><input name="p"></form></html>'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _route(self, form):
        url = urlsplit(self.path)
        params = {k: v[0] for k, v in parse_qs(url.query, keep_blank_values=True).items()}
        params.update(form)
        if url.path == "/":
            return self._send(200, "<html><body>Another site</body></html>" if MODE == "other" else HOME)
        if MODE == "reflect":
            return self._send(200, "<html>You asked: " + html.escape(" ".join(params.values()), quote=False) + "</html>")
        page = self.page(url.path, params)
        if page is None:
            return self._send(404, "<html>Not found</html>")
        return self._send(*page)

    def do_GET(self):
        self._route({})

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode()
        self._route({k: v[0] for k, v in parse_qs(raw).items()})

    def page(self, path, params):
        if path != "/results.php":
            return None
        value = params.get("p", "")
        match = re.search(r"\'\) OR (\d+)=(\d+)#$", value)
        rows = ""
        if MODE == "vuln" and match and match.group(1) == match.group(2):
            rows = "".join("<li><a href=\"product.php?id=%d\">Product %d</a></li>" % (i, i) for i in range(12))
        return 200, "<html><h1>Results</h1><ul>" + rows + "</ul></html>"


if __name__ == "__main__":
    serve(Handler, HTTPServer)
