#!/usr/bin/env python3
"""VegaDNS axfr_get command injection mock (no CVE).

VGD_MODE
  vuln      /vegadns/axfr_get?hostname=..&domain=;cat /etc/<file>; returns the file (passwd entry, or a cat error for an absent file)
  patched   axfr_get rejects the domain: the page carries no command output
  catchall  every path returns a passwd entry (the absent-file control must keep it clean)
"""
import os
from urllib.parse import urlsplit, parse_qs
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("VGD_MODE", "patched")
PASSWD = "root:x:0:0:root:/root:/bin/bash\n"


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
        if MODE == "catchall":
            return self._send(200, PASSWD)
        if u.path == "/vegadns/axfr_get":
            q = parse_qs(u.query)
            dom = q.get("domain", [""])[0]
            if MODE == "vuln" and dom.startswith(";cat /") and dom.endswith(";"):
                f = dom[len(";cat /"):-1]
                if f == "etc/passwd":
                    return self._send(200, PASSWD)
                return self._send(200, "cat: /%s: No such file or directory\n" % f)
            return self._send(200, "Invalid domain")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
