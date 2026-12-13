#!/usr/bin/env python3
# Mock for an elFinder 2.1.60 connector at /php/connector.minimal.php (CVE-2022-26960).
#
#   vuln    : "open" returns the volume listing (absolute "url" option, volume directory
#             /srv/www/htdocs/files); the "file" command checks only that the decoded target
#             starts with the volume root, then resolves ".." — a traversal reads /etc/passwd.
#   patched : same listing; the "file" command rejects any target that leaves the volume.
import base64
import json
import os
import posixpath
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlparse, parse_qs
from mocklib import serve

MODE = os.environ.get("ELFINDER_MODE", "patched")

ROOT = "/srv/www/htdocs/files"
PASSWD = "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"


def listing():
    root = {"name": "Files", "hash": "l1_Lw", "phash": "", "mime": "directory",
            "volumeid": "l1_", "read": 1, "write": 1, "size": 0}
    return {"cwd": root, "files": [root], "api": "2.1060",
            "options": {"path": "Files", "url": "http://example.test/files/",
                        "disabled": [], "separator": "/"}}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="application/json"):
        if isinstance(body, (dict, list)): body = json.dumps(body)
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlparse(self.path)
        if u.path != "/php/connector.minimal.php":
            return self._send(404, "Not found", "text/plain")
        q = parse_qs(u.query)
        cmd = (q.get("cmd") or [""])[0]
        if cmd == "open":
            return self._send(200, listing())
        if cmd == "file":
            tgt = (q.get("target") or [""])[0]
            try:
                path = base64.b64decode(tgt[3:] + "=" * (-len(tgt[3:]) % 4)).decode()
            except Exception:
                return self._send(200, {"error": ["errFile"]})
            if not path.startswith(ROOT):
                return self._send(200, {"error": ["errFile"]})
            if MODE == "vuln":
                real = posixpath.normpath(path)
                if real == "/etc/passwd":
                    return self._send(200, PASSWD, "application/octet-stream")
            return self._send(200, {"error": ["errFile"]})
        self._send(200, {"error": ["errUnknownCmd"]})

    def do_POST(self): self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
