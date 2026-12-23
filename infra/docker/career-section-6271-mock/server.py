#!/usr/bin/env python3
"""Career Section mock (CVE-2026-6271). Nothing is executed: the product is read from the probe text.

CAREER_MODE:
  vuln     1.7: the CV is stored as <time>_<name> and the PHP probe "runs" once
  stored   1.7 on a server that returns the PHP source
  patched  1.8: only PDF/DOC are accepted
  nojob    1.7 with no public job page (version only)
  other    another plugin's readme, no job page
"""
import os
import re
import time
from email.parser import BytesParser
from email.policy import default
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("CAREER_MODE", "patched")
VERSION = "1.8" if MODE == "patched" else "1.7"
JOB = "/csection/developer-job/"
UPLOADS = "/wp-content/uploads/cs_applicant_submission_files/"
NONCE = "0123456789"
FILES = {}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        body = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _form(self):
        return '<form method="post" enctype="multipart/form-data"><input type="hidden" name="csaf_form_nonce" value="%s"></form>' % NONCE

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if path == "/wp-content/plugins/career-section/readme.txt":
            title = "Some Other Plugin" if MODE == "other" else "Career Section"
            return self._send(200, "=== %s ===\nStable tag: %s\n" % (title, VERSION), "text/plain")
        if MODE in ("nojob", "other"):
            return self._send(404, "Not found")
        if self.path == "/?post_type=csection":
            return self._send(200, '<a href="http://mock/csection/feed/">feed</a>\n<a href="http://mock%s">Developer job</a>' % JOB)
        if path == JOB:
            return self._send(200, self._form())
        if path.startswith(UPLOADS) and path[len(UPLOADS):] in FILES:
            data = FILES[path[len(UPLOADS):]]
            found = re.match(rb"<\?php echo 'NOCTIS'\.\((\d+)\*(\d+)\)\.'END'; @unlink\(__FILE__\);", data)
            if MODE == "vuln" and found:
                del FILES[path[len(UPLOADS):]]
                return self._send(200, "NOCTIS%dEND" % (int(found[1]) * int(found[2])))
            return self._send(200, data, "text/plain")
        self._send(404, "Not found")

    def do_POST(self):
        data = self.rfile.read(int(self.headers.get("Content-Length", "0")))
        if self.path != JOB or MODE in ("nojob", "other"):
            return self._send(404, "Not found")
        head = b"Content-Type: " + self.headers.get("Content-Type", "").encode() + b"\r\n\r\n"
        parts = {p.get_param("name", header="content-disposition"): p for p in BytesParser(policy=default).parsebytes(head + data).iter_parts()}
        if "cv" not in parts or "first_name" not in parts or parts.get("csaf_form_nonce") is None or parts["csaf_form_nonce"].get_content().strip() != NONCE:
            return self._send(403, "Nonce verification failed")
        name = parts["cv"].get_filename()
        if MODE == "patched" and not name.endswith((".pdf", ".doc", ".docx")):
            return self._send(500, "Invalid file type. Only PDF/DOC/DOCX allowed.")
        if len(FILES) > 100:
            FILES.clear()
        FILES["%d_%s" % (int(time.time()), name)] = parts["cv"].get_payload(decode=True)
        self._send(200, '<div id="snackbar">Application has been sent with your cv.</div>' + self._form())


if __name__ == "__main__":
    serve(Handler, HTTPServer)
