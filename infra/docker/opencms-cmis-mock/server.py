#!/usr/bin/env python3
"""OpenCms CMIS query servlet, modelled on alkacon/opencms-docker 10.5.0 and 10.5.1."""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("OPENCMS_MODE", "patched")  # vuln | patched | echo | other
PREFIX = os.environ.get("OPENCMS_PREFIX", "")
FILES = {"file:///etc/passwd": "root:x:0:0:root:/root:/bin/bash"}
if os.environ.get("OPENCMS_WINDOWS") == "1":
    FILES = {"file:///c:/windows/win.ini": "; for 16-bit app support\n[fonts]\n"}


class Handler(BaseHTTPRequestHandler):
    server_version = "Apache-Chemistry-OpenCMIS/1.0.0"
    sys_version = ""

    def log_message(self, *args):
        pass

    def _send(self, code, body):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode("utf-8", "replace")
        if MODE == "echo":
            self._send(500, "root:x:0:0:root:/root:/bin/bash")
            return
        if MODE == "other" or self.path != PREFIX + "/cmisatom/cmis-online/query":
            self._send(404, "Not found")
            return
        entity = re.search(r'SYSTEM "([^"]+)"', body)
        if MODE == "vuln" and entity and entity.group(1) in FILES:
            self._send(500, "Execution of query &quot;q=*:*&amp;" + FILES[entity.group(1)])
        elif MODE == "vuln":
            self._send(500, "runtime error")
        else:
            self._send(400, "Invalid query request!")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
