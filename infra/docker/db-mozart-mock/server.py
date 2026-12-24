#!/usr/bin/env python3
# Mock of the Mozart FM transmitter upload script (never runs the upload: it computes what the probe would print). MODE: vuln | noexec | patched | other.
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("MOZART_MODE", "patched")
FILES = {}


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

    def _other(self):
        # Another product that answers 200 to every path and mentions an FM transmitter.
        self._send(200, "<html><title>Router</title><form><input name='PSW' type='password'></form>Buy our FM transmitter kits</html>")

    def do_GET(self):
        if MODE == "other":
            return self._other()
        if self.path == "/":
            return self._send(200, "<html><title>Main</title>FM TRANSMITTER<td>MACHINE MODEL</td></html>")
        if self.path.startswith("/upload/") and self.path[8:] in FILES:
            src = FILES.pop(self.path[8:])
            if MODE == "noexec":
                return self._send(200, src.decode(), "text/plain")
            m = re.search(rb"\((\d+)\*(\d+)\)", src)
            if m:
                return self._send(200, "NOCTIS%dEND" % (int(m[1]) * int(m[2])))
        self._send(404, "Not found")

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        if MODE == "other":
            return self._other()
        if self.path != "/upload_file.php":
            return self._send(404, "Not found")
        if MODE not in ("vuln", "noexec"):
            return self._send(401, "Login required")
        m = re.search(rb'name="file"; filename="([^"/\\]+)"\r\n[^\r]*\r\n\r\n(.*?)\r\n--', body, re.S)
        if not m or b'name="fileupload"' not in body:
            return self._send(400, "No file")
        FILES[m[1].decode()] = m[2]
        self._send(200, "Upload: " + m[1].decode())


if __name__ == "__main__":
    serve(Handler, HTTPServer)  # HTTP:80 + HTTPS:443
