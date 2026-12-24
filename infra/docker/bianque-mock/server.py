#!/usr/bin/env python3
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs

from mocklib import serve

MODE = os.environ.get("BIANQUE_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    server_version = "Microsoft-IIS/10.0"
    sys_version = ""

    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _form(self):
        n = int(self.headers.get("Content-Length") or 0)
        return {k: v[0] for k, v in parse_qs(self.rfile.read(n).decode(), keep_blank_values=True).items()}

    # MODE: vuln | patched (parameterised) | errorall (same database error for every value) | other
    PATH = "/AppService/BQMedical/WebServiceForFirstaidApp.asmx/GetLyfsByParams"
    ERR = "System.Data.SqlClient.SqlException: Unclosed quotation mark after the character string ''."

    def do_GET(self):
        self._send(404, "Not found")

    def do_POST(self):
        form = self._form()
        if self.path != self.PATH or MODE == "other":
            self._send(404, "Not found")
        elif MODE == "errorall" or (MODE == "vuln" and "'" in form.get("strOpid", "")):
            self._send(500, self.ERR, "text/plain")
        else:
            self._send(200, "[]", "application/json")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
