#!/usr/bin/env python3
# Mock for CVE-2002-2033 — FAQManager faqmanager.cgi "toc" arbitrary file read.
#
# faqmanager.cgi opens the file named by "toc" as is; an encoded NUL byte (%00)
# ends the name, so any file the web server can read is returned.
#
# FAQMGR_MODE
#   vuln    : the file named by toc is returned (path cut at the NUL byte).
#   patched : toc reduced to a base name inside the FAQ directory — error page.
#   blanket : prints /etc/passwd on every faqmanager.cgi request.
#   honeypot: fake /etc/passwd for any toc ENDING in etc/passwd.
# FAQMGR_OS     linux (default) | windows — which file set the vuln mode serves.
# FAQMGR_SCRIPT URL path of the script, default "/cgi-bin/faqmanager.cgi".
import os
import posixpath
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("FAQMGR_MODE", "patched")
OS = os.environ.get("FAQMGR_OS", "linux")
SCRIPT = os.environ.get("FAQMGR_SCRIPT", "/cgi-bin/faqmanager.cgi")
ROOT = "/var/www/faq"

PASSWD = (
    "root:x:0:0:root:/root:/bin/bash\n"
    "daemon:x:1:1:daemon:/usr/sbin:/bin/sh\n"
    "nobody:x:65534:65534:nobody:/nonexistent:/bin/sh\n"
)
WININI = "; for 16-bit app support\n[fonts]\n[extensions]\n[mci extensions]\n"
FILES = {"/etc/passwd": PASSWD} if OS == "linux" else {"/windows/win.ini": WININI}
PAGE_ERR = "<html><body>Cannot open FAQ file.</body></html>\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parts = urlsplit(self.path)
        if parts.path != SCRIPT:
            self._send(404, "<html><body><h1>404 Not Found</h1></body></html>")
            return
        toc = ""
        for k, v in parse_qsl(parts.query, keep_blank_values=True):
            if k == "toc":
                toc = v
        if MODE == "blanket":
            self._send(200, PASSWD)
            return
        if MODE == "honeypot":
            t = toc.split("\0")[0]
            if t.endswith("etc/passwd"):
                self._send(200, PASSWD)
            elif t.endswith("windows/win.ini"):
                self._send(200, WININI)
            else:
                self._send(200, PAGE_ERR)
            return
        content = None
        if toc:
            if MODE == "patched":
                toc = ROOT + "/" + posixpath.basename(toc)
            if "\0" in toc:
                toc = toc.split("\0")[0] if MODE == "vuln" else None
            if toc:
                content = FILES.get(posixpath.normpath(toc))
        self._send(200, PAGE_ERR if content is None else content)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
