#!/usr/bin/env python3
"""Amasty Order Attributes upload route.

AMASTY_MODE:    vuln | patched (4.0.0: attribute_code is required)
AMASTY_VARIANT: "" | noread (upload accepted, media not served)
"""
import base64
import json
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN = os.environ.get("AMASTY_MODE", "patched") == "vuln"
VARIANT = os.environ.get("AMASTY_VARIANT", "")
ROUTE = re.compile(r"^/rest(/default|/all)?/V1/amasty_orderattr/uploadFile$")
FILES = {}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json"):
        data = body if isinstance(body, bytes) else body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path in FILES and VARIANT != "noread":
            self._send(200, FILES[self.path], "text/plain")
        else:
            self._send(404, "Not found", "text/html")

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        if not ROUTE.match(self.path):
            return self._send(404, '{"message":"Request does not match any route."}')
        if not VULN:
            return self._send(400, '{"message":"\\"%fieldName\\" is required.","parameters":{"fieldName":"attributeCode"}}')
        try:
            content = json.loads(raw)["fileContent"]
            name = os.path.basename(content["fileName_with_extension"])
            data = base64.b64decode(content["base64_encoded_data"], validate=True)
        except (ValueError, KeyError, TypeError):
            return self._send(400, '{"message":"bad request"}')
        stored = "/%s/%s/%s" % (name[0], name[1], name)
        FILES["/media/amasty_checkout" + stored] = data
        self._send(200, json.dumps(stored))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
