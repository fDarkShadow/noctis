#!/usr/bin/env python3
import os, posixpath, ssl, threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlparse, parse_qs
from mocklib import serve

VULN_MODE = os.environ.get("VIGORCONNECT_MODE", "patched") == "vuln"

FP_BODY = b"<html><title>DrayTek VigorConnect</title><body>VigorConnect</body></html>"

# Directory the servlet joins show_file_name onto (6 levels deep).
UPLOAD_DIR = "/opt/VigorConnect/tomcat/webapps/ACSServer/upload"

PASSWD_BODY = (
    "root:x:0:0:root:/root:/bin/bash\n"
    "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
    "bin:x:2:2:bin:/bin:/usr/sbin/nologin\n"
    "sys:x:3:3:sys:/dev:/usr/sbin/nologin\n"
    "nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin\n"
).encode()


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html", extra_headers=None):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parsed = urlparse(self.path)
        path = parsed.path

        if path == "/":
            self._send(200, FP_BODY)
            return

        if path == "/ACSServer/DownloadFileServlet":
            qs = parse_qs(parsed.query)
            show_file = qs.get("show_file_name", [""])[0]

            if not VULN_MODE:
                self._send(403, b"Access denied")
                return

            # Resolve the path as the servlet does: only a climb that really
            # lands on /etc/passwd returns it (an absent file comes back empty).
            resolved = posixpath.normpath(posixpath.join(UPLOAD_DIR, show_file.replace("\\", "/")))
            if resolved == "/etc/passwd":
                self._send(200, PASSWD_BODY, "application/octet-stream",
                           {"Content-Disposition": "attachment; filename=passwd"})
            else:
                self._send(200, b"", "application/octet-stream")
            return

        self._send(404, b"Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
