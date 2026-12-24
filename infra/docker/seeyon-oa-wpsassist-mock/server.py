#!/usr/bin/env python3
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

VULN = os.environ.get("SEEYON_MODE", "patched") == "vuln"
VARIANT = os.environ.get("MOCK_VARIANT", "")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _body(self):
        return self.rfile.read(int(self.headers.get("Content-Length", 0))).decode("latin-1")

    files = {}

    def do_POST(self):
        data = self._body()
        url = urlsplit(self.path)
        if url.path != "/seeyon/wpsAssistServlet":
            return self._send(404, "Not Found")
        q = parse_qs(url.query)
        m = re.search(r"([^/]+\.jsp)$", q.get("realFileType", [""])[0])
        content = re.search(r"\r\n\r\n(<%.*?%>)\r\n--", data, re.S)
        if not VULN or q.get("flag") != ["save"] or not m or not content:
            return self._send(200, '{"success":false}', "application/json")
        Handler.files[m[1]] = content[1]
        self._send(200, '{"officeTransResultFlag":true,"success":true}', "application/json")

    def do_GET(self):
        name = self.path.lstrip("/")
        if name not in Handler.files:
            return self._send(404, "Not Found")
        code = Handler.files[name]
        # "noexec": the file is stored and served as text.
        if VARIANT == "noexec":
            return self._send(200, code, "text/plain")
        m = re.search(r'"noctis" \+ \((\d+) \* (\d+)\)', code)
        if ".delete()" in code:
            del Handler.files[name]
        self._send(200, "noctis%d" % (int(m[1]) * int(m[2])) if m else "")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
