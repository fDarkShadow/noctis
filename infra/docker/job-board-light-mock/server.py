#!/usr/bin/env python3
"""JobBoard Job listing registration upload (CVE-2024-43243), after the 1.2.6 / 1.2.7 code.

JBL_MODE:
  vuln      readme 1.2.6, any extension whose content starts like an image is stored and "run"
  patched   readme 1.2.7, the extension is checked: nothing is stored
  fixed_old_readme  1.2.7 code behind a 1.2.6 readme (nothing stored)
  no_exec   1.2.6, the stored file is returned as text
  no_picture  1.2.6, the registration form has no picture field (option off)
  slow_mail   vuln, but the registration reply comes after the client gave up (hanging SMTP)
"""
import os
import re
import time
from email.parser import BytesParser
from email.policy import HTTP
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("JBL_MODE", "patched")
NONCE = "0a1b2c3d4e"
FILES = {}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        data = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        if url.path == "/wp-content/plugins/job-board-light/readme.txt":
            version = "1.2.7" if MODE == "patched" else "1.2.6"
            return self._send(200, "=== JobBoard Job listing plugin ===\nStable tag: %s\n" % version, "text/plain")
        if url.path == "/registration/" or parse_qs(url.query).get("pagename") == ["registration"]:
            picture = "" if MODE == "no_picture" else '<input type="file" name="profilepicture" />'
            return self._send(200, '<form id="jobboard_registration" method="post">%s'
                                   '<input type="hidden" name="_wpnonce" value="%s" /></form>' % (picture, NONCE))
        name = url.path.rsplit("/", 1)[-1]
        if url.path.startswith("/wp-content/uploads/") and name in FILES:
            src = FILES[name]
            if MODE == "no_exec":
                return self._send(200, src, "text/plain")
            del FILES[name]
            m = re.search(r"'NOCTIS'\.\((\d+)\*(\d+)\)\.'END'", src)
            if not m:
                return self._send(200, "GIF89a")
            return self._send(200, "GIF89aNOCTIS%dENDCLEANED" % (int(m[1]) * int(m[2])))
        self._send(404, "Not found", "text/plain")

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", "0")))
        if "iv-submit-listing=register" not in self.path:
            return self._send(404, "Not found", "text/plain")
        msg = BytesParser(policy=HTTP).parsebytes(
            b"Content-Type: " + self.headers.get("Content-Type", "").encode() + b"\r\n\r\n" + body)
        fields, upload = {}, None
        for part in msg.iter_parts():
            key = part.get_param("name", header="content-disposition")
            if part.get_filename():
                upload = (part.get_filename(), part.get_payload(decode=True).decode())
            else:
                fields[key] = part.get_content().strip()
        if fields.get("_wpnonce") != NONCE:
            return self._send(403, "Are you cheating:wpnonce1?")
        complete = all(fields.get(k) for k in ("iv_member_user_name", "iv_member_email", "iv_member_password"))
        if complete and upload and MODE in ("vuln", "no_exec", "slow_mail") and upload[1].startswith("GIF89a"):
            FILES[time.strftime("%Y%m%d%H%M%S", time.gmtime()) + upload[0]] = upload[1]
        if MODE == "slow_mail":
            time.sleep(32)
        self.send_response(302)
        self.send_header("Location", "/my-account/")
        self.send_header("Content-Length", "0")
        self.end_headers()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
