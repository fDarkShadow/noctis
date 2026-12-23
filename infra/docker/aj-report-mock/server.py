#!/usr/bin/env python3
"""AJ-Report data set test route behind the share token filter.

AJREPORT_MODE is vuln (AJ-Report listens internally on 9095) / vuln_port (it listens on the port the client
targets) / patched / other (a catch-all site answering every request alike).
"""
import base64
import hashlib
import hmac
import json
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("AJREPORT_MODE", "patched")
SECRET = b"aj-report" if MODE.startswith("vuln") else b"noctis-patched-secret"


def signed(token):
    parts = (token or "").split(".")
    if len(parts) != 3:
        return False
    mac = hmac.new(SECRET, f"{parts[0]}.{parts[1]}".encode(), hashlib.sha256).digest()
    return hmac.compare_digest(base64.urlsafe_b64encode(mac).rstrip(b"=").decode(), parts[2])


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json;charset=UTF-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        if MODE == "other":
            return self._send(200, raw.decode("utf-8", "replace"))
        if self.path != "/dataSet/testTransform":
            return self._send(404, '{"code":"404"}')
        if not signed(self.headers.get("Share-Token")):
            return self._send(500, '{"code":"REPORT_SHARE_LINK_INVALID"}')
        body = json.loads(raw)
        api_url = json.loads(body["dynSentence"])["apiUrl"]
        port = self.headers.get("Host", "").rsplit(":", 1)[-1] if MODE == "vuln_port" else "9095"
        if api_url != f"http://127.0.0.1:{port}/gaeaDict/all":
            return self._send(200, '{"code":"4001","message":"connection refused"}')
        script = body["dataSetTransformDtoList"][0]["transformScript"]
        a, b = re.search(r"\((\d+)L \* (\d+)L\)", script).groups()
        row = {"noctis": f"NOCTIS{int(a) * int(b)}"}
        return self._send(200, json.dumps({"code": "200", "data": {"total": 0, "data": [row]}}, separators=(",", ":")))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
