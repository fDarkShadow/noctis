#!/usr/bin/env python3
"""BuilderEngine upload handler mock (CVE-2025-34100).

BE_MODE: vuln (open handler), patched (handler denied), other (the stock jQuery File Upload example elsewhere in
the same path, whose files live next to the handler). No PHP is executed: a stored file that prints
"NOCTIS".(a*b) answers with the result and is removed.
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

HANDLER = "/themes/dashboard/assets/plugins/jquery-file-upload/server/php/"
FILES = {}

from mocklib import serve

MODE = os.environ.get("BE_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        path = urlsplit(self.path).path
        if path == HANDLER and MODE != "patched":
            name = "blogimage.jpg"
            url = "http:\\/\\/x" + (HANDLER + "files/" if MODE == "other" else "/files/").replace("/", "\\/") + name
            delete = "http:\\/\\/x" + HANDLER.replace("/", "\\/") + "?file=" + name
            if MODE == "other":
                delete = "http:\\/\\/x\\/upload\\/?file=" + name
            return self._send(200, '{"files":[{"name":"%s","size":1,"url":"%s","deleteUrl":"%s","deleteType":"DELETE"}]}' % (name, url, delete), "text/plain")
        content = FILES.get(path)
        code = re.search(r'<\?php echo "NOCTIS"\.\((\d+)\*(\d+)\); @unlink\(__FILE__\);\?>', content or "")
        if code:
            del FILES[path]
            return self._send(200, "NOCTIS%d" % (int(code[1]) * int(code[2])))
        self._send(404, "Not found", "text/plain")

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("latin-1")
        m = re.search(r'name="files\[\]"; filename="([\w.-]+)"\r\n[^\r]*\r\n\r\n(.*?)\r\n--', body, re.S)
        if urlsplit(self.path).path != HANDLER or MODE != "vuln" or not m:
            return self._send(403, "Forbidden", "text/plain")
        FILES["/files/" + m[1]] = m[2]
        self._send(200, '{"files":[{"name":"%s"}]}' % m[1], "text/plain")

    def do_HEAD(self):
        self._send(404, "")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
