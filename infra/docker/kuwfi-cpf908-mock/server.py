#!/usr/bin/env python3
"""KuWFi CPF908-CP5 LTE router mock (CVE-2025-43983 software version).

CPF908_MODE  vuln      affected software version
             patched   later software version
             other     another goform router
             catchall  every path echoes the request line
"""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("CPF908_MODE", "patched")
VERSIONS = {"vuln": "WEB5.0_LCD_20210125", "patched": "WEB5.0_LCD_20230301", "other": "BD_MF79USV1.0.0B03"}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        if MODE == "catchall":
            return self._send(200, self.path, "text/html")
        if url.path != "/goform/goform_get_cmd_process":
            return self._send(404, "Not found", "text/plain")
        values = {"wa_inner_version": VERSIONS[MODE], "cr_version": "", "hardware_version": "MV8.003"}
        wanted = parse_qs(url.query).get("cmd", [""])[0].split(",")
        self._send(200, json.dumps({k: values.get(k, "") for k in wanted}))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
