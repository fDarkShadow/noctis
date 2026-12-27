#!/usr/bin/env python3
"""HAWKI LDAP login page (CVE-2024-25976). Modes (HAWKI_MODE): vuln, patched (escaped), noldap, subdir (vuln under /HAWKI), other."""
import os
import html
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("HAWKI_MODE", "patched")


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
        path = unquote(urlsplit(self.path).path)
        prefix = "/HAWKI" if MODE == "subdir" else ""
        if not (path == prefix + "/login.php" or path.startswith(prefix + "/login.php/")):
            return self._send(404, "Not found")
        action = path if MODE != "patched" else html.escape(path, quote=True)
        if MODE == "noldap":
            form = "<form action='oidc_login.php' class='column' method='post'><button>Login</button></form>"
        else:
            form = '<form action = "' + action + '" class="column" method = "post" >\n<input type = "text" name = "account">\n</form>'
        title = "Some app" if MODE == "other" else "HAWKI"
        self._send(200, "<html>\n<head>\n<title>" + title + "</title>\n</head>\n<body>\n" + form + "\n</body>\n</html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
