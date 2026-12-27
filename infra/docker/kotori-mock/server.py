#!/usr/bin/env python3
# Kotori data export API (vuln: <=0.29.1 evaluates "from", patched: 0.30.0).
# KOTORI_MODE=other answers 404, always_db says "database not found" to any date. Nothing is evaluated: only the comparison is parsed.
import os
import re
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("KOTORI_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urllib.parse.urlsplit(self.path)
        m = re.match(r"^/api/(hiveeyes)/([^/]+)/[^/]+/[^/]+/data\.json$", url.path)
        if MODE == "other" or not m:
            self._send(404, "<html><title>404 - No Such Resource</title></html>", "text/html")
            return
        begin = urllib.parse.parse_qs(url.query).get("from", ["now"])[0]
        cmp_ = re.match(r"^datetime\(2001,1,1\)if\((\d+)\*(\d+)==(\d+)\)else\(noctisfalse\)$", begin)
        true_expr = cmp_ and int(cmp_[1]) * int(cmp_[2]) == int(cmp_[3])
        if (MODE == "vuln" and true_expr) or (MODE == "always_db" and cmp_):
            db = "%s_%s" % (m[1].replace("-", "_"), m[2])
            self._send(400, "Unhandled exception: database not found: " + db, "text/html")
        else:
            self._send(400, "Unhandled exception: Unknown expression: " + begin, "text/html")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
