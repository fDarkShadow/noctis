#!/usr/bin/env python3
"""ManageEngine DeviceExpert scheduleresult.de directory traversal mock (no CVE).

MDE_MODE
  vuln      /NCMContainer.cc has the DeviceExpert title; /scheduleresult.de/?FileName=..%5C x9 + windows/win.ini or etc/passwd returns the file
  patched   the traversal is rejected (404)
  catchall  every path returns the title and file content (the absent-file control must keep it clean)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("MDE_MODE", "patched")
PAGE = "<html><title>>ManageEngine DeviceExpert<</title></html>"
WININI = "; for 16-bit app support\r\n[fonts]\r\n[extensions]\r\n"
PASSWD = "root:x:0:0:root:/root:/bin/bash\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if MODE == "catchall":
            return self._send(200, PAGE + WININI + PASSWD)
        if self.path == "/NCMContainer.cc":
            return self._send(200, PAGE)
        pre = "/scheduleresult.de/?FileName=" + "..%5C" * 9
        if MODE == "vuln" and self.path.startswith(pre):
            f = self.path[len(pre):]
            if f == "windows/win.ini":
                return self._send(200, WININI)
            if f == "etc/passwd":
                return self._send(200, PASSWD)
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
