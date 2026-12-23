#!/usr/bin/env python3
# h2oGPT OpenAI-compatible files API mock (CVE-2026-65700).
# H2OGPT_MODE: vuln (default API key EMPTY, token used as directory, Linux),
# vuln_old (builds before the reply named the file), vuln_windows, patched (token with a path is rejected), auth (API key set),
# other (unrelated application).
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("H2OGPT_MODE", "patched")
PASSWD = "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
WIN_INI = "; for 16-bit app support\r\n[fonts]\r\n[extensions]\r\n[files]\r\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _catchall(self):
        # Honeypot: the same passwd file for any request.
        if MODE == "catchall":
            self.rfile.read(int(self.headers.get("Content-Length", 0)))
            self._send(200, "root:x:0:0:root:/root:/bin/bash\n", "text/plain")
            return True
        return False

    def do_GET(self):
        if self._catchall():
            return
        parts = self.path.split("/")
        if MODE == "other" or len(parts) != 5 or parts[1:3] != ["v1", "files"] or parts[4] != "content":
            return self._send(404, '{"detail":"Not Found"}')
        auth = self.headers.get("Authorization", "")
        if MODE == "auth" and auth != "Bearer s3cr3t-api-key":
            return self._send(401, '{"detail":"Unauthorized"}')
        token = auth.split(" ", 1)[-1]
        name = parts[3]
        if MODE == "patched" and ("/" in token or ".." in token):
            return self._send(400, '{"detail":"Invalid token"}')
        if MODE == "vuln" and token == "/etc" and name == "passwd":
            return self._send(200, PASSWD, "application/octet-stream")
        if MODE == "vuln_old":
            if token == "/etc" and name == "passwd":
                return self._send(200, PASSWD, "application/octet-stream")
            return self._send(404, '{"detail":"File not found"}')
        if MODE == "vuln_windows" and token == "C:/Windows" and name == "win.ini":
            return self._send(200, WIN_INI, "application/octet-stream")
        return self._send(404, '{"detail":"retrieve_file_content: %s: File not found"}' % name)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
