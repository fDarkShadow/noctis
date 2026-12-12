#!/usr/bin/env python3
"""zml.cgi mock (CVE-2001-1209).

ZML_MODE:
  vuln       /cgi-bin/zml.cgi?file=<traversal>/etc/passwd%00 returns a passwd file
  patched    zml.cgi present but refuses traversal (200, no file content)
  absent     no zml.cgi (404)
  blanket    honeypot: zml.cgi answers any file parameter with a passwd file
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote
from mocklib import serve

MODE = os.environ.get("ZML_MODE", "patched")
PASSWD = "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"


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
        path, _, query = self.path.partition("?")
        if MODE == "absent" or path != "/cgi-bin/zml.cgi":
            return self._send(404, "<html>Not Found</html>")
        f = unquote(query[5:]) if query.startswith("file=") else ""
        if MODE == "blanket" and f:
            return self._send(200, PASSWD)
        if MODE == "vuln" and f.endswith("etc/passwd\0"):
            # emulates the traversal: only the real /etc/passwd is served, an absent dir is not
            if "noctis-absent" in f:
                return self._send(200, "<html>Cannot open file</html>")
            return self._send(200, PASSWD)
        self._send(200, "<html>ZML</html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
