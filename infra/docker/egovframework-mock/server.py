#!/usr/bin/env python3
"""eGovFramework common components web editor image upload (CVE-2025-34336).

Modelled on EgovWebEditorImageController / EgovFileUploadUtil / EgovMultipartResolver. Nothing is
ever stored. EGOV_VERSION=431 (default): GET and POST open, the multipart filter refuses types
outside the upload list, Korean messages. EGOV_VERSION=506: no GET mapping, the filter skips empty
files, English messages. Modes: vuln, patched (5.0.7: login required), formonly (GET open, POST
needs login), static (the form page answers every request), refuseall (5.0.0-5.0.4: every upload
refused).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("EGOV_MODE", "patched")

EN = os.environ.get("EGOV_VERSION") == "506"
BAD = "It is not a supported file type." if EN else "지원되는 파일유형이 아닙니다."
OK = "File transfer succeeded." if EN else "파일이 전송되었습니다."
UPLOAD = ("gif", "jpg", "jpeg", "png", "xls", "xlsx")
IMAGES = ("gif", "jpg", "jpeg", "png")


def form(msg):
    return ('<html><head><title>이미지 추가</title><script>var msg = "%s";'
            ' if ( msg!="" ) alert(msg);</script></head><body>'
            '<form action="" method="post" enctype="multipart/form-data">'
            '<input type="file" name="file"><input type="text" name="url" id="f_url" value="">'
            '</form></body></html>' % msg)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8", headers=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _login(self):
        self._send(302, "", headers=[("Location", "/uat/uia/egovLoginUsr.do")])

    def do_GET(self):
        if self.path != "/utl/wed/insertImage.do":
            return self._send(404, "Not found")
        if MODE == "patched":
            return self._login()
        if EN and MODE != "static":
            return self._send(405, "Method Not Allowed")
        self._send(200, form(""))

    def do_POST(self):
        data = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        if self.path != "/utl/wed/insertImage.do":
            return self._send(404, "Not found")
        if MODE == "static":
            return self._send(200, form(""))
        if "multipart/form-data" not in self.headers.get("Content-Type", "") or b'filename="' not in data:
            return self._send(500, "Current request is not a multipart request")
        part = data.split(b'filename="', 1)[1]
        name = part.split(b'"', 1)[0].decode("utf-8", "replace")
        content = part.split(b"\r\n\r\n", 1)[1].rsplit(b"\r\n--", 1)[0]
        ext = name.rsplit(".", 1)[-1].lower()
        # EgovMultipartResolver runs in a servlet filter, before any login check.
        if ext not in UPLOAD and (content or not EN):
            return self._send(500, '<html><body><p class="title">FILE EXTENSION DENY ERROR</p></body></html>')
        if MODE in ("patched", "formonly"):
            return self._login()
        allowed = UPLOAD if EN else IMAGES
        if MODE == "refuseall" or ext not in allowed:
            return self._send(200, form(BAD))
        # Empty files are never saved by uploadFilesExt, and no message is shown.
        self._send(200, form(OK if content else ""))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
