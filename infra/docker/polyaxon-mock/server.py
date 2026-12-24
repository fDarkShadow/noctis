#!/usr/bin/env python3
"""Polyaxon artifacts API: vuln (traversal), patched (400), catch-all (passwd everywhere), other product."""
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote, urlsplit
from mocklib import serve

MODE = os.environ.get("POLYAXON_MODE", "patched")
PASSWD = "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"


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

    def do_GET(self):
        url = urlsplit(self.path)
        if MODE == "catchall":
            return self._send(200, PASSWD, "application/octet-stream")
        if MODE == "other" or not (url.path.startswith("/streams/v1/") and url.path.endswith("/artifact")):
            return self._send(404, "Not found")
        run = unquote(url.path.split("/")[-2])
        path = parse_qs(url.query).get("path", [""])[0]
        if MODE == "patched" and path.startswith(".."):
            return self._send(400, "Invalid path: path traversal")
        if run == ".." and path.startswith("../") and path.endswith("/etc/passwd"):
            return self._send(200, PASSWD, "application/octet-stream")
        return self._send(404, "Artifact not found: filepath=%s/%s" % (run, path))


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
