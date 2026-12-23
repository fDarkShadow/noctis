#!/usr/bin/env python3
"""SiYuan publish-mode mock (CVE-2026-54066, CVE-2026-69083, CVE-2026-134245,
CVE-2026-134249).

SIYUAN_MODE: vuln (3.6.5, /assets/ decodes twice) | patched (3.7.0, 404).
SIYUAN_VERSION overrides the announced version; SIYUAN_HISTORY (proxied | direct) guards /history/.
The asset search runs raw SQL in vuln mode and refuses it in patched mode (3.7.3).
"""
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import unquote

from mocklib import serve

MODE = os.environ.get("SIYUAN_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    server_version = "noctis-mock"
    sys_version = ""

    def log_message(self, *args):
        pass

    def _send(self, code, body, ct, extra=()):
        body = body.encode()
        self.send_response(code)
        for k, v in extra:
            self.send_header(k, v)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/api/system/version":
            version = os.environ.get("SIYUAN_VERSION") or ("3.6.5" if MODE == "vuln" else "3.7.0")
            return self._send(200, '{"code":0,"msg":"","data":"%s"}' % version, "application/json")
        if self.path == "/api/system/bootProgress":
            return self._send(200, '{"code":0,"msg":"","data":{"progress":100,"details":"Finishing boot..."}}', "application/json")
        history = os.environ.get("SIYUAN_HISTORY")
        if history and self.path.startswith("/history/"):
            return self._history(history)
        once = unquote(self.path)
        if MODE == "vuln" and once.lower() == "/assets/%2e%2e/%2e%2e/conf/conf.json":
            conf = '{\n  "logLevel": "debug",\n  "appearance": {\n    "mode": 0\n  },\n  "accessAuthCode": "mock"\n}\n'
            if self.headers.get("Range") == "bytes=0-95":
                return self._send(206, conf[:96], "application/json", [("Accept-Ranges", "bytes")])
            return self._send(200, conf, "application/json")
        return self._send(404, "", "text/plain")

    def _history(self, layout):
        # CVE-2026-134249: "proxied" sits behind a local reverse proxy, "direct" does not.
        forged = self.headers.get("X-Forwarded-For") == "127.0.0.1"
        local = self.headers.get("Host", "").startswith("localhost:")
        if layout == "proxied" and local and forged and MODE == "vuln":
            name = self.path[len("/history/"):]
            return self._send(404, "404 page not found", "text/plain",
                              [("Content-Disposition", "attachment; filename=" + name)])
        return self._send(401, '{"code":-1,"msg":"Auth failed"}', "application/json")

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length", "0"))).decode("latin-1")
        if self.path != "/api/search/fullTextSearchAssetContent":
            return self._send(404, "", "text/plain")
        if MODE != "vuln":
            return self._send(200, '{"code":-1,"msg":"SQL search requires administrator privileges","data":null}', "application/json")
        count = 1333 if '"method":2' in raw and "n<31*43" in raw else 0
        body = '{"code":0,"msg":"","data":{"assetContents":[],"matchedAssetCount":%d,"pageCount":%d}}' % (count, count)
        return self._send(200, body, "application/json")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
