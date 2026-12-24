#!/usr/bin/env python3
"""FreePBX admin/ajax.php endpoint handler. FREEPBX_MODE: vuln | patched | other"""
import json
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

MODE = os.environ.get("FREEPBX_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _body(self):
        return self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode()

    def _reply(self):
        u = urlsplit(self.path)
        q = parse_qs(u.query)
        if MODE == "other" or u.path != "/admin/ajax.php":
            return self._send(404, "Not found")
        brand = q.get("brand", [""])[0]
        m = re.search(r"CONCAT\(0x7e,0x4e4f43544953,\(SELECT (\d+)\*(\d+)\),0x7e\)", brand)
        if MODE == "vuln" and m and brand.startswith("x' AND EXTRACTVALUE"):
            return self._send(500, "<h1>Whoops</h1><p>SQLSTATE[HY000]: General error: 1105 XPATH syntax error: '~NOCTIS%d~'</p>" % (int(m.group(1)) * int(m.group(2))))
        # patched: the module refuses anonymous callers and echoes the request
        return self._send(403, "<p>Ajax Request declined - brand=%s</p>" % brand.replace("<", "&lt;"))

    def do_GET(self):
        self._reply()

    def do_POST(self):
        self._reply()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
