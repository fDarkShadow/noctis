#!/usr/bin/env python3
"""CMScout iBrowser plugin mock under /cmscout. CMS_MODE: vuln (lang traversal prints /etc/passwd or win.ini) |
patched (lang ignored) | echo (every request prints a passwd line -> the absent-file control suppresses it).
Raw "../" sequences reach the handler unnormalised (BaseHTTPRequestHandler does not rewrite the path)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs, unquote
from mocklib import serve

MODE = os.environ.get("CMS_MODE", "patched")
PASSWD = "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
WININI = "; for 16-bit app support\n[fonts]\n[extensions]\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlsplit(self.path)
        if u.path != "/cmscout/tiny_mce/plugins/ibrowser/ibrowser.php":
            return self._send(404, "Not found")
        if MODE == "echo":
            return self._send(200, PASSWD)
        lang = unquote(u.query.split("lang=", 1)[1]) if "lang=" in u.query else "en"
        lang = lang.split("\x00", 1)[0]
        if MODE == "vuln":
            if lang.endswith("/etc/passwd"):
                return self._send(200, "<html>" + PASSWD + "</html>")
            if lang.endswith("windows/win.ini"):
                return self._send(200, "<html>" + WININI + "</html>")
        self._send(200, "<html>iBrowser</html>")

    def do_POST(self):
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
