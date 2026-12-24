#!/usr/bin/env python3
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

VULN = os.environ.get("SANGFOR_EDR_MODE", "patched") == "vuln"
VARIANT = os.environ.get("MOCK_VARIANT", "")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _body(self):
        return self.rfile.read(int(self.headers.get("Content-Length", 0))).decode("latin-1")

    def do_GET(self):
        url = urlsplit(self.path)
        if url.path != "/tool/log/c.php" or not VULN:
            return self._send(404, "Not Found")
        q = parse_qs(url.query)
        cmd = q.get("host", [""])[0]
        out = ""
        m = re.fullmatch(r"echo noctis\$\(\((\d+)\*(\d+)\)\)", cmd)
        # "noexec": the page shows the parameter back and runs nothing.
        if VARIANT != "noexec" and q.get("strip_slashes") == ["system"] and m:
            out = "noctis%d" % (int(m[1]) * int(m[2]))
        self._send(200, "<html><body><h3>Log Helper</h3><form><input name=host value='%s'></form>"
                        "<pre>%s\n</pre></body></html>" % (cmd, out))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
