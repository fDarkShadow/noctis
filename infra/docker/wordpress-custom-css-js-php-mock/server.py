#!/usr/bin/env python3
"""Custom css-js-php mock (CVE-2026-6433): vuln, patched (plugin removed), reflect (echoes the request)."""
import os
import re
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs

from mocklib import serve

MODE = os.environ.get("MOCK_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=UTF-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self._send(404, "Not Found")

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode("latin-1")
        if MODE == "reflect":
            return self._send(200, raw)
        if self.path != "/wp-admin/admin-ajax.php":
            return self._send(404, "Not Found")
        form = {k: v[0] for k, v in parse_qs(raw).items()}
        if MODE == "vuln" and form.get("action") == "fc_ajax_call" and form.get("operation") == "wce_editor_inline_code":
            row = re.search(r"UNION SELECT 1,2,0x706870,0x([0-9a-f]+),", form.get("id", ""))
            if row:
                code = bytes.fromhex(row.group(1)).decode()
                sum_ = re.fullmatch(r"<\?php echo 'NOCTIS'\.\((\d+)\*(\d+)\);exit;", code)
                if sum_:
                    return self._send(200, "NOCTIS%d" % (int(sum_.group(1)) * int(sum_.group(2))))
            return self._send(200, "")
        self._send(400, "0")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
