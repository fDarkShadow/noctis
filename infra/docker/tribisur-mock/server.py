#!/usr/bin/env python3
"""Tribisur mock — CVE-2010-0958 (hayoo theme traversal + scripts.php version).

TRIBISUR_MODE:
  vuln          hayoo include reads /etc/passwd (QoD 75).
  vuln_version  traversal blocked, scripts.php shows //v2.1 (QoD 70).
  patched       traversal blocked, scripts.php shows //v2.2 (clean).
  decoy         no TRIBISUR name, //v2.1 marker, no include (product gate; clean).
  passwd        blanket responder: every request returns passwd text (control request
                for an absent file must expose it; clean).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("TRIBISUR_MODE", "patched")
DIRS = ("/Tribisur", "/tribisur", "")
PASSWD = "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"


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
        if MODE == "passwd":
            return self._send(200, PASSWD, "text/plain")
        for d in DIRS:
            if path == d + "/modules/hayoo/index.php":
                if MODE == "vuln" and "../" in query and "etc/passwd" in query:
                    return self._send(200, "<html><body>" + PASSWD + "</body></html>")
                return self._send(200, "<html><body>hayoo</body></html>")
            if path == d + "/scripts.php":
                if MODE == "decoy":
                    return self._send(200, "<html>// other script //v2.1</html>")
                ver = "2.2" if MODE == "patched" else "2.1"
                return self._send(200, "<html><head><title>TRIBISUR</title></head><body>TRIBISUR //v%s</body></html>" % ver)
        return self._send(404, "Not found")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
