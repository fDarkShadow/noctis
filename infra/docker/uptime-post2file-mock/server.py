#!/usr/bin/env python3
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs

from mocklib import serve

MODE = os.environ.get("UPTIME_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    server_version = "Apache"
    sys_version = ""

    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _form(self):
        n = int(self.headers.get("Content-Length") or 0)
        return {k: v[0] for k, v in parse_qs(self.rfile.read(n).decode(), keep_blank_values=True).items()}

    # MODE: vuln | patched (upload refused) | noexec (file stored but served as text) | other
    FILES = {}
    LOGIN = '<html><body><form name="login"></form><ul id="uptimeInfo"><li>up.time 7.2.0 (build 9)</li></ul></body></html>'

    def do_GET(self):
        path = self.path.split("?")[0]
        if path == "/index.php":
            self._send(200, "<html><body>Welcome</body></html>" if MODE == "other" else self.LOGIN)
        elif path.startswith("/wizards/") and path[9:] in self.FILES:
            src = self.FILES[path[9:]]
            m = re.search(r"'NOCTIS'\.\((\d+)\*(\d+)\)\.'END'", src)
            if MODE == "vuln" and m:
                if "@unlink(__FILE__)" in src:
                    del self.FILES[path[9:]]
                self._send(200, "NOCTIS%dEND" % (int(m.group(1)) * int(m.group(2))))
            else:
                self._send(200, src, "text/plain")
        else:
            self._send(404, "Not found")

    def do_POST(self):
        form = self._form()
        if self.path != "/wizards/post2file.php" or MODE == "other":
            self._send(404, "Not found")
        elif MODE == "patched":
            self._send(403, "Forbidden")
        elif "file_name" not in form:
            self._send(500, "<html><head><title></title></head></html>")
        else:
            self.FILES[os.path.basename(form["file_name"])] = form.get("script", "")
            self._send(200, "<html><head><title></title></head></html>")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
