#!/usr/bin/env python3
# Mock for CVE-2011-4518 — PROMOTIC SCADA/HMI web server directory traversal.
#
# PROMOTIC_MODE
#   vuln    : /webdir/ paths with backslash "..\" sequences leave the web root and
#             return the file (present files only; missing -> 404).
#   patched : the traversal is rejected (404), like a missing file.
#   blanket : tarpit returning win.ini for every /webdir/ path except default.htm.
#   nofp    : vulnerable traversal but no PROMOTIC fingerprint on default.htm.
# PROMOTIC_OS
#   windows (default) : only c:\windows\win.ini exists.
#   winnt             : only c:\winnt\win.ini exists.
import os
import posixpath
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote

from mocklib import serve

MODE = os.environ.get("PROMOTIC_MODE", "patched")
OS = os.environ.get("PROMOTIC_OS", "windows")
WEBROOT = "/promotic/web"

WIN_INI = "; for 16-bit app support\r\n[fonts]\r\n[extensions]\r\n[mci extensions]\r\n[files]\r\n"
FILES = {"winnt": {"/winnt/win.ini": WIN_INI}}.get(OS, {"/windows/win.ini": WIN_INI})
FILES[WEBROOT + "/webdir/default.htm"] = (
    "<html><head><title>PROMOTIC</title></head><body><h1>Welcome</h1><span>PROMOTIC WEB Server</span></body></html>"
)


def resolve(path):
    p = unquote(path.split("?")[0]).replace("\\", "/").lower()
    return posixpath.normpath(WEBROOT + "/" + p.lstrip("/"))


class Handler(BaseHTTPRequestHandler):
    server_version = "Pm" if MODE != "nofp" else "Generic"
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

    def do_GET(self):
        p = self.path
        if p.startswith("/webdir/default.htm"):
            if MODE == "nofp":
                self._send(200, "<html><body>generic</body></html>")
            else:
                self._send(200, FILES[WEBROOT + "/webdir/default.htm"])
            return
        if MODE == "blanket" and p.startswith("/webdir/"):
            self._send(200, WIN_INI, "text/plain")
            return
        target = resolve(p)
        if MODE not in ("vuln", "nofp") and not target.startswith(WEBROOT + "/"):
            target = None
        content = FILES.get(target) if target else None
        if content is None:
            self._send(404, "<html><body>Not Found</body></html>")
        else:
            self._send(200, content, "text/plain")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
