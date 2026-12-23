#!/usr/bin/env python3
"""XML-RPC management interface of an ifm O3D3xx sensor (CVE-2026-121613)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

# vuln: O3D303 | patched: the calls are refused | other: a device of another range
MODE = os.environ.get("IFM_MODE", "patched")


def struct(members):
    body = "".join("<member><name>%s</name><value><string>%s</string></value></member>" % m for m in members)
    return ('<?xml version="1.0" encoding="UTF-8"?>\n<methodResponse><params><param><value><struct>%s'
            "</struct></value></param></params></methodResponse>" % body)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/xml")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8", "replace")
        if self.path != "/api/rpc/v1/com.ifm.efector/":
            return self._send(404, "")
        if MODE == "patched":
            return self._send(401, "Unauthorized")
        article = "O2D500" if MODE == "other" else "O3D303"
        if "<methodName>getAllParameters</methodName>" in raw:
            return self._send(200, struct([("ArticleNumber", article), ("DeviceType", "1:2")]))
        if "<methodName>getSWVersion</methodName>" in raw:
            return self._send(200, struct([("IFM_Software", "1.90.107"), ("Linux", "3.14.34")]))
        self._send(200, "<methodResponse><fault></fault></methodResponse>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
