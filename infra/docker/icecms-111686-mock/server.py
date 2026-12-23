#!/usr/bin/env python3
"""IceCMS mock. vuln: num reaches the SQL text and the error is returned; vuln_proxy: same behind /api;
patched: num is typed as an integer; hidden: the error message is not returned."""
import json
from urllib.parse import unquote
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("ICECMS_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        prefix = "/api" if MODE == "vuln_proxy" else ""
        base = prefix + "/WebArticle/findarticlesbynum/"
        if not self.path.startswith(base):
            return self._send(404, '{"status":404}')
        num = unquote(self.path.rsplit("/", 1)[1])
        if num.isdigit():
            return self._send(200, "[]")
        if MODE.startswith("vuln"):
            msg = ("\n### Error querying database.  Cause: java.sql.SQLSyntaxErrorException: Undeclared variable: "
                   + num)
        elif MODE == "hidden":
            msg = "Internal error"
        else:
            msg = 'Failed to convert value of type String to required type Integer; For input string: "%s"' % num
        self._send(400, json.dumps({"code": 400, "msg": msg, "data": None}))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
