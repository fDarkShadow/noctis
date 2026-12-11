#!/usr/bin/env python3
# Mock for CVE-2002-0232 — MRTG mrtg.cgi "cfg" file disclosure (first line only).
#
# MRTG_MODE
#   vuln    : mrtg.cgi?cfg=<path with ../> shows the first line of that file.
#   patched : mrtg.cgi never opens the requested file (generic error page).
#   blanket : tarpit printing the passwd first line for every request.
# MRTG_OS  linux (default) : /etc/passwd.  windows : windows/win.ini.  winnt : boot.ini.
# MRTG_BASE  CGI location of the script (default /cgi-bin).
import os
import posixpath
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("MRTG_MODE", "patched")
OS = os.environ.get("MRTG_OS", "linux")
BASE = os.environ.get("MRTG_BASE", "/cgi-bin")
ROOT = "/var/www/mrtg"

FILES = {
    "linux": {"/etc/passwd": "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"},
    "windows": {"/windows/win.ini": "; for 16-bit app support\r\n[fonts]\r\n[extensions]\r\n"},
    "winnt": {"/boot.ini": "[boot loader]\r\ntimeout=30\r\n"},
}[OS]


class Handler(BaseHTTPRequestHandler):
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
        u = urlsplit(self.path)
        if MODE == "blanket":
            self._send(200, "<html><pre>root:x:0:0:root:/root:/bin/bash</pre></html>")
            return
        if u.path != BASE + "/mrtg.cgi":
            self._send(404, "Not found")
            return
        cfg = parse_qs(u.query).get("cfg", [""])[0]
        if MODE != "vuln" or not cfg:
            self._send(200, "<html><body>ERROR: cannot read configuration file</body></html>")
            return
        target = posixpath.normpath(ROOT + "/" + cfg)
        content = FILES.get(target)
        if content is None:
            self._send(200, "<html><body>ERROR: cannot read configuration file</body></html>")
            return
        first = content.splitlines()[0]
        self._send(200, "<html><body>ERROR: CFG Error in \"%s\", line 1: %s</body></html>" % (cfg, first))

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
