#!/usr/bin/env python3
"""Mock of the CloudStack integration API port."""
import json
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("CLOUDSTACK_MODE", "patched")  # vuln, patched, mainapi, other


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _body(self):
        return self.rfile.read(int(self.headers.get("Content-Length", 0))).decode("latin-1")

    def do_GET(self):
        q = parse_qs(urlsplit(self.path).query)
        if MODE == "other" or urlsplit(self.path).path != "/client/api" or q.get("command") != ["listCapabilities"]:
            self._send(404, "Not found")
        elif MODE == "mainapi":
            self._send(401, json.dumps({"listcapabilitiesresponse": {"errorcode": 401, "errortext": "unable to verify user credentials and/or request signature"}}), "application/json")
        else:
            version = os.environ.get("CLOUDSTACK_VERSION") or ("4.19.0.0" if MODE == "vuln" else "4.19.0.2")
            self._send(200, json.dumps({"listcapabilitiesresponse": {"capability": {"securitygroupsenabled": False, "cloudstackversion": version}}}, separators=(",", ":")), "application/json")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
