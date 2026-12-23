#!/usr/bin/env python3
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("ICECMS_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json"):
        if not isinstance(body, str):
            body = json.dumps(body, ensure_ascii=False, separators=(",", ":"))
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        prefix = "/WebResource/findresourcebynum/"
        path = self.path
        if MODE == "vuln_api":
            if not path.startswith("/api/"):
                self._send(200, "<!doctype html><title>IceCMS</title>", "text/html")
                return
            path = path[4:]
        if not path.startswith(prefix):
            self._send(404, {"status": 404})
        elif MODE in ("vuln", "vuln_api"):
            word = self.path.rsplit("%20", 1)[-1]
            self._send(200, {"code": 500, "msg": "\n### Error querying database.  Cause: "
                             "java.sql.SQLSyntaxErrorException: You have an error in your SQL syntax; check the "
                             "manual that corresponds to your MySQL server version for the right syntax to use near '"
                             + word + "' at line 3\n### The error may exist in com/ttice/icewkment/mapper/"
                             "ResourceMapper.java (best guess)"})
        else:
            self._send(400, {"status": 400, "error": "Bad Request"})


if __name__ == "__main__":
    serve(Handler, HTTPServer)
