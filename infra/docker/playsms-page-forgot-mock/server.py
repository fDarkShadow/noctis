#!/usr/bin/env python3
"""PlaySMS page_forgot.php mock. PSMS_MODE: vuln (apps_path[themes] with a null byte prints /etc/passwd or win.ini) |
patched (parameter ignored) | echo (every path after the home page prints a passwd line -> the absent-file control
suppresses it). PSMS_OTHER=1: the home page is not PlaySMS. PSMS_DIR: install folder (default /playsms)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, unquote
from mocklib import serve

MODE = os.environ.get("PSMS_MODE", "patched")
OTHER = os.environ.get("PSMS_OTHER", "") == "1"
DIR = os.environ.get("PSMS_DIR", "/playsms")
PASSWD = "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
WININI = "; for 16-bit app support\n[fonts]\n[extensions]\n"
HOME = '<html><head><script src="/jscss/selectbox.js"></script></head><body><img src="powered_by_playsms.gif"></body></html>'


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
        if u.path == DIR + "/index.php":
            return self._send(200, "<html>Shop</html>" if OTHER else HOME)
        if MODE == "echo" and u.path.startswith(DIR + "/"):
            return self._send(200, PASSWD)
        if u.path != DIR + "/plugin/themes/default/page_forgot.php":
            return self._send(404, "Not found")
        q = unquote(u.query)
        target = q.split("apps_path[themes]=", 1)[1] if "apps_path[themes]=" in q else ""
        if "\x00" in target:
            target = target.split("\x00", 1)[0]
            if MODE == "vuln":
                if target == "/etc/passwd":
                    return self._send(200, "<html>" + PASSWD + "</html>")
                if target.endswith("windows/win.ini"):
                    return self._send(200, "<html>" + WININI + "</html>")
        self._send(200, "<html>Forgot password</html>")

    def do_POST(self):
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
