#!/usr/bin/env python3
"""Floci health, API Gateway management and mapping templates (CVE-2026-108598). FLOCI_MODE: vuln (JVM 2.1.0) or patched (2.2.0); FLOCI_VARIANT: native (2.1.0 native binary), legacy (1.5.11 health body), other (no Floci health)."""
import os
import re
import time
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qsl, urlsplit
from mocklib import serve

VULN = os.environ.get("FLOCI_MODE", "patched") == "vuln"
VARIANT = os.environ.get("FLOCI_VARIANT", "")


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

    def _body(self):
        return self.rfile.read(int(self.headers.get("Content-Length", 0) or 0)).decode(errors="replace")

    apis = {}

    def _version(self):
        if VARIANT == "legacy":
            return "1.5.11"
        return "2.1.0" if VULN else "2.2.0"

    def _json(self, code, obj):
        self._send(code, json.dumps(obj, separators=(",", ":")), "application/json")

    def do_GET(self):
        path = urlsplit(self.path).path
        if path == "/_floci/health" and VARIANT != "other":
            if VARIANT == "legacy":
                return self._json(200, {"version": self._version(), "edition": "floci-always-free", "services": {}})
            return self._json(200, {"version": self._version(), "original_edition": "floci-always-free", "edition": "community", "services": {}})
        m = re.match(r"/restapis/(\w+)/resources$", path)
        if m and m[1] in self.apis:
            return self._json(200, {"item": [{"id": "root0001", "path": "/"}]})
        m = re.match(r"/restapis/(\w+)/noctis/_user_request_/$", path)
        if m and m[1] in self.apis:
            tpl = self.apis[m[1]]
            if VULN and VARIANT != "native":
                tpl = tpl.replace('$util.getClass().forName("java.lang.Runtime").getName()', "java.lang.Runtime")
            return self._send(200, tpl, "application/json")
        if path == "/restapis":
            return self._json(200, {"item": [{"id": k} for k in self.apis]})
        self._send(404, "Not found")

    def do_POST(self):
        body = self._body()
        path = urlsplit(self.path).path
        if path == "/restapis":
            api = os.urandom(5).hex()
            self.apis[api] = ""
            return self._json(201, {"id": api, "name": json.loads(body)["name"], "rootResourceId": "root0001"})
        if re.match(r"/restapis/\w+/deployments$", path):
            return self._json(201, {"id": "dep0001"})
        self._send(404, "Not found")

    def do_PUT(self):
        body = self._body()
        m = re.match(r"/restapis/(\w+)/resources/root0001/methods/GET(/.*)?$", urlsplit(self.path).path)
        if not m or m[1] not in self.apis:
            return self._send(404, "Not found")
        if m[2] == "/integration/responses/200":
            self.apis[m[1]] = json.loads(body)["responseTemplates"]["application/json"]
        self._json(201, {})

    def do_DELETE(self):
        m = re.match(r"/restapis/(\w+)$", urlsplit(self.path).path)
        if m and self.apis.pop(m[1], None) is not None:
            return self._send(202, "")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
