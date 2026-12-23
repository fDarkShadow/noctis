#!/usr/bin/env python3
"""Mock of the openIMIS ReportBro previewer (CVE-2026-82489).

OPENIMIS_MODE: vuln (printIf reaches os), patched (release 2026-10: authentication required),
sandboxed (anonymous preview, but datetime has no sys attribute)."""
import json
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("OPENIMIS_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ctype="text/html; charset=utf-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self._send(404, "Not found")

    def do_PUT(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        if self.path != "/api/report/reportbro/preview":
            return self._send(404, "Not found")
        if MODE == "patched":
            return self._send(401, '{"detail":"Authentication credentials were not provided."}', "application/json")
        try:
            expr = json.loads(raw)["report"]["docElements"][0]["printIf"]
        except (ValueError, KeyError, IndexError, TypeError):
            return self._send(400, "invalid report values")
        product = re.search(r"popen\('echo NOCTIS\$\(\((\d+)\*(\d+)\)\)'\)", expr)
        if MODE == "vuln" and product:
            info = "time data 'NOCTIS%d\\n' does not match format '%%Y'" % (int(product.group(1)) * int(product.group(2)))
        else:
            info = "Sorry, modules are not allowed in attribute access"
        error = "ReportBroError: msg_key=errorMsgInvalidExpression, object_id=1, field=printIf, info=%s, context=%s" % (info, expr)
        self._send(200, json.dumps({"errors": [error]}))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
