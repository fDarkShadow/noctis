#!/usr/bin/env python3
"""DB-GPT personal plugin upload: vuln applies the file name as a path, patched refuses it."""
import os
import re
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from mocklib import serve

MODE = os.environ.get("DBGPT_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain", headers=()):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for k, v in headers:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        data = self.rfile.read(length).decode("latin-1")
        name = re.search(r'name="doc_file"; filename="([^"]*)"', data)
        if self.path != "/api/v1/personal/agent/upload" or MODE == "other" or not name:
            return self._send(404, '{"detail":"Not Found"}', "application/json")
        if name.group(1) != "..":
            msg = "Upload Personal Plugin Error unexpected"
        elif MODE == "windows":
            msg = "Upload Personal Plugin Error [WinError 5] Access is denied: 'C:\\\\dbgpt\\\\plugins\\\\..'"
        elif MODE == "vuln":
            msg = "Upload Personal Plugin Error [Errno 21] Is a directory: '/app/plugins/..'"
        else:
            msg = "Upload Personal Plugin Error Invalid plugin file: Invalid filename"
        self._send(200, '{"success":false,"err_code":"E0023","err_msg":"%s","data":null}' % msg, "application/json")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
