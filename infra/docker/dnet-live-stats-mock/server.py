#!/usr/bin/env python3
"""DNET Live-Stats mock — CVE-2010-4858 (team.rc5-72.php showlang local file inclusion).

DNET_MODE:
  vuln      team.rc5-72.php includes ?showlang= against a fake file system (../ climb, NUL cut).
  windows   same, with a Windows file system (windows/win.ini).
  patched   showlang is confined to the language directory (traversal ignored).
  blanket   passwd content for every request to the page (the absent-file control must expose it; clean).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote

from mocklib import serve

MODE = os.environ.get("DNET_MODE", "patched")
DIRS = ("/dnet", "", "/live-stats", "/stats")
PASSWD = "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
WININI = "; for 16-bit app support\n[fonts]\n[extensions]\n[mci extensions]\n[files]\n"


def fs_read(value):
    value = value.split("\0", 1)[0]
    if not value.startswith("../"):
        return None
    rest = value
    while rest.startswith("../"):
        rest = rest[3:]
    if MODE == "windows":
        return WININI if rest == "windows/win.ini" else None
    return PASSWD if rest == "etc/passwd" else None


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
        path, _, query = self.path.partition("?")
        for d in DIRS:
            if path == d + "/team.rc5-72.php":
                if MODE == "blanket":
                    return self._send(200, "<html><body>team\n%s</body></html>" % PASSWD)
                value = ""
                for part in query.split("&"):
                    if part.startswith("showlang="):
                        value = unquote(part[9:])
                body = fs_read(value) or "" if MODE in ("vuln", "windows") else ""
                return self._send(200, "<html><body>RC5-72 team stats<pre>%s</pre></body></html>" % body)
        return self._send(404, "Not found")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
