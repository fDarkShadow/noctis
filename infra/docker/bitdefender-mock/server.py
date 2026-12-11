#!/usr/bin/env python3
# Mock for CVE-2014-5350 — BitDefender GravityZone "Arrakis" HTTP daemon traversal.
#
# BD_MODE
#   vuln    : encoded ../ in the path, or ?id=../ on downloadFullKitEpc, reads files
#             (BD_VARIANT = dot | dl restricts which of the two forms is vulnerable).
#   patched : same endpoints, traversal is rejected (404).
#   blanket : tarpit returning /etc/passwd for every request except "/".
# BD_OS   linux (default) : /etc/passwd exists.  windows : windows/win.ini exists.
import os
import posixpath
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("BD_MODE", "patched")
VARIANT = os.environ.get("BD_VARIANT", "both")
OS = os.environ.get("BD_OS", "linux")
ROOT = "/opt/bitdefender/web"

PASSWD = (
    "root:x:0:0:root:/root:/bin/bash\n"
    "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
)
WIN_INI = "; for 16-bit app support\r\n[fonts]\r\n[extensions]\r\n[files]\r\n"
FILES = {"/windows/win.ini": WIN_INI} if OS == "windows" else {"/etc/passwd": PASSWD}


class Handler(BaseHTTPRequestHandler):
    server_version = "Arrakis"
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

    def version_string(self):
        return "Arrakis"

    def do_GET(self):
        u = urlsplit(self.path)
        if u.path == "/":
            self._send(200, "<html><title>GravityZone</title></html>\n")
            return
        if MODE == "blanket":
            self._send(200, PASSWD, "text/plain")
            return
        if MODE != "vuln":
            self._send(404, "Not found")
            return
        raw = unquote(u.path)
        if u.path.startswith("/webservice/CORE/downloadFullKitEpc/"):
            if VARIANT == "dot":
                self._send(404, "Not found")
                return
            q = unquote(u.query)
            if not q.startswith("id="):
                self._send(404, "Not found")
                return
            target = posixpath.normpath("/" + q[3:])
            content = FILES.get(target)
            if content is None:
                self._send(404, "Not found")
            else:
                self._send(200, content, "text/plain")
            return
        if VARIANT == "dl" or "/../" not in raw:
            self._send(404, "Not found")
            return
        target = posixpath.normpath(ROOT + raw)
        content = FILES.get(target)
        if content is None:
            self._send(404, "Not found")
        else:
            self._send(200, content, "text/plain")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
