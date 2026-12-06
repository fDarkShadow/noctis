#!/usr/bin/env python3
"""Mock Lexmark MarkVision Enterprise — GfdFileUploadServlet directory
traversal upload (CVE-2014-8741, ZDI-14-410).

POST /mve/upload/gfd (multipart: "success", "failure", "datafile") stores the
datafile under C:\\Program Files\\Lexmark\\Markvision Enterprise\\apps\\library\\
gfd-scheduled\\ as <base>-<millis><ext> and answers with the "success" value,
"$fn" replaced by the stored name in quotes (as Nessus 80554 records:
>success - "nessus-1421070914970.txt"<). The about page
/mve/help/en/inventory/am_about.html gives the version.

Modes (MVE_MODE):
  vuln     — 2.0.0: the client file name is used as-is, so "..\\" climbs out
             of gfd-scheduled; a file landing in tomcat\\webapps\\ROOT\\ is
             served at /<name>, and a .jsp is "executed": the mock evaluates
             the `out.print("NOCTIS" + (A + B) + "END")` line the way Jasper
             would and honours the self-delete (`.delete()`).
  static   — 2.0.0, traversal works but ROOT serves files as plain text (no
             JSP engine): the GET returns the source, never the computed sum.
  patched  — 2.1.0: only the last path component of the file name is kept,
             so the upload stays in gfd-scheduled (not web-reachable).
"""
import ntpath
import os
import re
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit
from mocklib import serve

MODE = os.environ.get("MVE_MODE", "patched")
VERSION = "2.1.0" if MODE == "patched" else "2.0.0"

INSTALL = "C:\\Program Files\\Lexmark\\Markvision Enterprise"
UPLOAD_DIR = INSTALL + "\\apps\\library\\gfd-scheduled"
WEBROOT = INSTALL + "\\tomcat\\webapps\\ROOT"
FILES = {}  # "/<name>" -> bytes (files that landed in tomcat\webapps\ROOT)
DISK = {}   # full Windows path -> bytes (everything stored)

JSP_PRINT_RE = re.compile(
    r'out\.print\(\s*"NOCTIS"\s*\+\s*\(\s*(\d+)\s*\+\s*(\d+)\s*\)\s*\+\s*"END"\s*\)'
)

ABOUT = (
    "<html><head><title>About</title></head><body>"
    "<h1>About Lexmark MarkVision Enterprise</h1>"
    "<p>MarkVision Enterprise {v}</p>"
    "<p>Copyright Lexmark International, Inc.</p></body></html>"
)


class Handler(BaseHTTPRequestHandler):
    server_version = "Apache-Coyote/1.1"
    sys_version = ""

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

    def _404(self, path):
        self._send(404, "<html><body><h1>HTTP Status 404 - %s</h1></body></html>" % path)

    def do_GET(self):
        path = urlsplit(self.path).path
        if path == "/mve/help/en/inventory/am_about.html":
            self._send(200, ABOUT.format(v=VERSION))
            return
        if path in FILES:
            src = FILES[path].decode("utf-8", "replace")
            if MODE == "vuln" and path.lower().endswith(".jsp"):
                out = ""
                m = JSP_PRINT_RE.search(src)
                if m:
                    out = "NOCTIS%dEND" % (int(m.group(1)) + int(m.group(2)))
                if ".delete()" in src:
                    FILES.pop(path, None)
                self._send(200, out)
            else:
                self._send(200, src, ct="text/plain")
            return
        self._404(path)

    def do_POST(self):
        path = urlsplit(self.path).path
        n = int(self.headers.get("Content-Length") or 0)
        data = self.rfile.read(n) if n else b""
        if path != "/mve/upload/gfd":
            self._404(path)
            return
        m = re.search(r"boundary=([^;\s]+)", self.headers.get("Content-Type", ""))
        if not m:
            self._send(500, "<html><body>Error</body></html>")
            return
        fields, fname, content = {}, None, None
        for part in data.split(b"--" + m.group(1).encode()):
            head, sep, body = part.partition(b"\r\n\r\n")
            if not sep:
                continue
            if body.endswith(b"\r\n"):
                body = body[:-2]
            hm = re.search(rb'name="([^"]+)"(?:; filename="([^"]*)")?', head)
            if not hm:
                continue
            if hm.group(2) is not None:
                fname, content = hm.group(2).decode("latin-1"), body
            else:
                fields[hm.group(1).decode()] = body.decode("latin-1")
        success = fields.get("success", "")
        failure = fields.get("failure", "")
        if not fname or content is None:
            self._send(200, "<html><body><textarea>%s</textarea></body></html>" % failure)
            return
        if MODE == "patched":
            fname = ntpath.basename(fname.replace("/", "\\"))
        base, ext = ntpath.splitext(fname)
        stored = "%s-%d%s" % (base, int(time.time() * 1000), ext)
        full = ntpath.normpath(UPLOAD_DIR + "\\" + stored.replace("/", "\\"))
        DISK[full] = content
        if ntpath.dirname(full).lower() == WEBROOT.lower():
            FILES["/" + ntpath.basename(full)] = content
        echo = success.replace("$fn", '"%s"' % ntpath.basename(full))
        self._send(200, "<html><body><textarea>%s</textarea></body></html>" % echo)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
