#!/usr/bin/env python3
import os
from html import escape
from urllib.parse import urlsplit, unquote
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN_MODE = os.environ.get("PMWIKI_MODE", "patched") == "vuln"
DIR = os.environ.get("PMWIKI_DIR", "/pmwiki")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlsplit(self.path)
        if u.path != DIR + "/pmwiki.php":
            return self._send(404, "<html><body>404 Not Found</body></html>")
        q = unquote(u.query)
        if q.startswith("n=Main.HomePage"):
            return self._send(200, "<html><head><title>Main / HomePage</title></head>"
                                   "<body>Welcome. Powered by PmWiki</body></html>")
        frm = q.split("?from=", 1)[1] if "?from=" in q else ""
        shown = frm if VULN_MODE else escape(frm)
        self._send(200, "<html><body>Powered by PmWiki<p>Back to %s</p></body></html>" % shown)

    do_POST = do_GET


if __name__ == "__main__":
    serve(Handler, HTTPServer)
