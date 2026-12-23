#!/usr/bin/env python3
# DedeCMS plus/flink.php (CVE-2021-48016).
# DEDE_MODE: vuln | patched (Referer escaped) | other (another product) | echo (reflects the Referer)
import os
import re
import json
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("DEDE_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if MODE == "other" or not self.path.startswith("/plus/flink.php?dopost=save"):
            return self._send(404, "Not Found")
        ref = self.headers.get("Referer", "")
        page = "<title>DedeCMS\u63d0\u793a\u4fe1\u606f</title><script>location='%s';</script>"
        m = re.fullmatch(r"<\?php echo 'noctis'\.\((\d+)\*(\d+)\)\.'([0-9a-f]+)';"
                         r"@unlink\(__FILE__\);die;__halt_compiler\(\);", ref)
        if MODE == "vuln" and m:
            out = "noctis%d%s" % (int(m[1]) * int(m[2]), m[3])
            return self._send(200, "<title>DedeCMS</title><script>location='" + out)
        if MODE == "echo":
            return self._send(200, page % ref)
        self._send(200, page % ref.replace("<", "&lt;"))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
