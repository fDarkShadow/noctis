#!/usr/bin/env python3
"""MedDream PACS Premium (PacsOne) mock for CVE-2025-57787, -57881, -58080 and -58087.

MOCK_MODE vuln / patched. MOCK_VARIANT: "catchall" echoes the request raw on every path, "other" is another product,
"login" asks for a session on config.php (the version test still applies), "escaped" is fixed code
behind an unchanged version number.
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

VULN = os.environ.get("MOCK_MODE", "patched") == "vuln"
VARIANT = os.environ.get("MOCK_VARIANT", "")
VERSION = "7.3.6.870" if VULN else "7.3.6.871"
LOGIN = ("<form method='post' action='authenticate.php'><input name='formUsername'></form>\n"
         "<SMALL>MedDream PACS Premium " + VERSION + "</SMALL>")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=UTF-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        path, query = url.path, parse_qs(url.query)
        if VARIANT == "catchall":
            return self._send(200, "<p>You requested " + unquote(self.path) + "</p>")
        if VARIANT == "other":
            return self._send(200, "<title>Other</title><form action='login'></form>")
        value = lambda key: query[key][0] if VULN and VARIANT != "escaped" else html.escape(query[key][0], quote=False)
        if path == "/Pacs/login.php":
            return self._send(200, LOGIN)
        if path == "/Pacs/modifyRoute.php" and {"source", "destination", "keytag"} <= set(query):
            return self._send(200, f"<h3><font color=red><u>{value('source')}</u> not found in database</font></h3>")
        if path == "/Pacs/config.php" and "status" in query:
            if VARIANT == "login":
                return self._send(200, LOGIN)
            return self._send(200, f"<font color='#383842'>{value('status')}</font>")
        return self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
