#!/usr/bin/env python3
"""Employee Records System mock (CVE-2021-4462). Uploaded PHP is never run: the marker is computed from its text.

vuln      uploadID.php stores any file and the .php one runs once, then removes itself.
patched   only image content is accepted.
noexec    the file is stored and served as text.
"""
import os
import re
from email.parser import BytesParser
from email.policy import default
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

MODE = os.environ.get("ERS_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    server_version = "Apache"
    sys_version = ""

    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    FILES = {}

    def do_GET(self):
        name = self.path[len("/uploads/employees_ids/"):] if self.path.startswith("/uploads/employees_ids/") else ""
        if name not in self.FILES:
            return self._send(404, "Not found")
        content = self.FILES[name]
        if MODE == "noexec":
            return self._send(200, content, "text/plain")
        del self.FILES[name]
        m = re.search(r"'NOCTIS'\.\((\d+)\*(\d+)\)\.'END'", content)
        self._send(200, "NOCTIS%dEND" % (int(m.group(1)) * int(m.group(2))) if m else "")

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        if self.path != "/dashboard/uploadID.php":
            return self._send(404, "Not found")
        msg = BytesParser(policy=default).parsebytes(b"Content-Type: " + self.headers.get("Content-Type", "").encode() + b"\r\n\r\n" + raw)
        for part in msg.iter_parts():
            name = part.get_filename()
            if part.get_param("name", header="content-disposition") == "employee_ID" and name:
                if MODE == "patched":
                    return self._send(400, '{"error":"only images are allowed"}', "application/json")
                stored = "Ag1rzKFWTlnCZhL_" + os.path.basename(name)
                self.FILES[stored] = part.get_payload(decode=True).decode("latin-1")
                return self._send(200, '{"upload_filename":"%s","selected_filename":"%s"}' % (stored, name), "application/json")
        self._send(400, '{"error":"no file"}', "application/json")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
