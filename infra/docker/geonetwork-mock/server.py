#!/usr/bin/env python3
"""GeoNetwork mock. GN_MODE: vuln (4.4.11, upload reaches the handler), patched (4.4.12, 403), vuln_nopost (4.2.16,
POST answered 404 by a front end), vuln_blocked (4.2.16, SLD tool answered 403 by a front end),
vuln_error (4.2.16, SLD tool answered 502),
other (another product with a look-alike error). The SLD tool (CVE-2026-55864) requests the URL in 4.4.11 and is gone (404) in 4.4.12."""
import json
import os
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("GN_MODE", "patched")
VERSIONS = {"vuln": "4.4.11", "patched": "4.4.12", "vuln_nopost": "4.2.16", "vuln_blocked": "4.2.16", "vuln_error": "4.2.16"}
BAD_ID = {"message": "Only the following are permitted in the id[\\w\\-.]+ is not a valid value for: id",
          "code": "runtime_exception", "description": None}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, obj):
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/geonetwork/srv/api/site" and MODE in VERSIONS:
            self._send(200, {"system/site/name": "My GeoNetwork catalogue",
                             "system/platform/version": VERSIONS[MODE], "system/platform/subVersion": "0"})
        else:
            self._send(404, {"message": "Not found"})

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        if MODE == "other":
            return self._send(400, BAD_ID)
        if self.path == "/geonetwork/srv/api/tools/ogc/sld":
            return self._sld(body)
        if self.path != "/geonetwork/srv/api/formatters" or MODE == "vuln_nopost":
            return self._send(404, {"message": "Not found"})
        cookie = self.headers.get("Cookie", "")
        token = self.headers.get("X-XSRF-TOKEN")
        if not token or "XSRF-TOKEN=" + token not in cookie or MODE == "patched":
            return self._send(403, {"message": "Access denied", "code": "forbidden"})
        if b'filename="noctis!probe.xsl"' in body:
            return self._send(400, BAD_ID)
        self._send(201, {})

    def _sld(self, body):
        if MODE == "vuln_blocked":
            return self._send(403, {"message": "Forbidden"})
        if MODE == "vuln_error":
            return self._send(502, {"message": "Bad gateway"})
        if MODE != "vuln":
            return self._send(404, {"message": "Not found"})
        url = urllib.parse.parse_qs(body.decode("latin-1")).get("url", [""])[0]
        message = None
        if url.startswith("http://"):
            try:
                urllib.request.urlopen(url + "?service=WMS&request=GetStyles&version=1.1.1&layers=noctis", timeout=5).read()
            except urllib.error.URLError as e:
                if isinstance(e.reason, ConnectionRefusedError):
                    message = "Connection refused (Connection refused)"
            except OSError:
                pass
        self._send(400, {"message": message, "code": "runtime_exception", "description": None})


if __name__ == "__main__":
    serve(Handler, HTTPServer)
