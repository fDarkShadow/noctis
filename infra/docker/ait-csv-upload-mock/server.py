#!/usr/bin/env python3
"""AIT CSV Import / Export upload-handler.php (CVE-2020-36849), after the public Metasploit module.

AIT_MODE: vuln (3.0.3) | patched (3.0.4) | fixed_old_changelog | no_exec | forbidden (stored, then refused with 403)
"""
import os
import re
from email.parser import BytesParser
from email.policy import HTTP
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve


class Base(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", headers=()):
        data = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        for k, v in headers:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def _body(self):
        return self.rfile.read(int(self.headers.get("Content-Length", "0")))

    def _multipart(self, body):
        msg = BytesParser(policy=HTTP).parsebytes(
            b"Content-Type: " + self.headers.get("Content-Type", "").encode() + b"\r\n\r\n" + body)
        fields, upload = {}, None
        for part in msg.iter_parts():
            if part.get_filename():
                upload = (part.get_filename(), part.get_payload(decode=True).decode())
            else:
                fields[part.get_param("name", header="content-disposition")] = part.get_content().strip()
        return fields, upload


def run(src):
    """What the test's PHP prints when the server runs it."""
    m = re.search(r"'NOCTIS'\.\((\d+)\*(\d+)\)\.'END'", src)
    return "NOCTIS%dEND" % (int(m[1]) * int(m[2])) if m else ""

MODE = os.environ.get("AIT_MODE", "patched")
FILES = {}


class Handler(Base):
    def do_GET(self):
        path = urlsplit(self.path).path
        if path == "/wp-content/plugins/ait-csv-import-export/changelog.txt":
            top = "v3.0.4, 2020-11-20\n* security fix\n\n" if MODE == "patched" else ""
            return self._send(200, top + "v3.0.3, 2019-05-02\n* fixes\n\nv2.9.0, 2018-01-10\n", "text/plain")
        name = path.rsplit("/", 1)[-1]
        if path.startswith("/wp-content/uploads/") and name in FILES:
            if MODE == "forbidden":
                return self._send(403, "Forbidden", "text/plain")
            if MODE == "no_exec":
                return self._send(200, FILES[name], "text/plain")
            return self._send(200, run(FILES.pop(name)))
        self._send(404, "Not found", "text/plain")

    def do_POST(self):
        body = self._body()
        if self.path != "/wp-content/plugins/ait-csv-import-export/admin/upload-handler.php":
            return self._send(404, "Not found", "text/plain")
        _, upload = self._multipart(body)
        if upload and MODE in ("vuln", "no_exec", "forbidden"):
            FILES[upload[0]] = upload[1]
        self._send(200, "Error: the file is not a valid CSV file")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
