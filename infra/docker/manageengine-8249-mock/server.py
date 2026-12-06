#!/usr/bin/env python3
"""Mock Zoho ManageEngine Desktop Central 9 — FileUploadServlet connectionId
file upload (CVE-2015-8249).

With action=rds_file_upload the real servlet writes the POST body to
  <webroot>/server-data/<customerId>/rds/scr-rec/<userName>-<computerName>-<connectionId>.7z
(userName is "null" for an unknown connection). computerName is checked for
traversal / script extensions (403), customerId goes through Long.parseLong,
connectionId is used unchecked: "x/../../../../../jspf/<name>.jsp%00" lands in
<webroot>/jspf/<name>.jsp once the old JRE truncates the path at the NUL byte.
The servlet sleeps 5 s before writing and answers 200 with an Upload_Status
header (Success when checkSumValue is the MD5 of the body, else Failed).

Modes (DESKTOPCENTRAL_MODE):
  vuln     — builds < 91093: writes the file; a .jsp under the web root is
             "executed" on GET: the mock evaluates the
             `out.print("NOCTIS" + (A + B) + "END")` line the way Tomcat would
             and honours the self-delete (`.delete()`).
  static   — writes the file but serves it as plain text (no JSP engine):
             the GET returns the uploaded source, never the computed sum.
  patched  — build 91093+: a non-numeric connectionId is refused with
             403 "Request Refused"; nothing is written.
Every response carries X-dc-header: yes, as on a real server.
"""
import hashlib
import os
import posixpath
import re
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

MODE = os.environ.get("DESKTOPCENTRAL_MODE", "patched")
WRITE_DELAY = float(os.environ.get("DESKTOPCENTRAL_WRITE_DELAY", "5"))

WEBROOT = "/dc/webapps/DesktopCentral"
SCRREC = WEBROOT + "/server-data/{cid}/rds/scr-rec"

# path -> bytes; a tiny in-memory filesystem
FILES = {}

JSP_PRINT_RE = re.compile(
    r'out\.print\(\s*"NOCTIS"\s*\+\s*\(\s*(\d+)\s*\+\s*(\d+)\s*\)\s*\+\s*"END"\s*\)'
)
BAD_NAME_RE = re.compile(r'(\.\.|[/\\:]|\.(jsp|jspx|js|html?|exe|bat)$)', re.I)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", extra=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-dc-header", "yes")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _body(self):
        n = int(self.headers.get("Content-Length") or 0)
        return self.rfile.read(n) if n else b""

    def do_POST(self):
        u = urlsplit(self.path)
        data = self._body()
        if u.path != "/fileupload":
            self._send(404, "Not found")
            return
        q = {k: v[0] for k, v in parse_qs(u.query, keep_blank_values=True).items()}
        conn = q.get("connectionId", "")
        comp = q.get("computerName", "")
        if BAD_NAME_RE.search(comp) or (
            MODE == "patched" and conn and not conn.strip().isdigit()
        ):
            self._send(403, "<html><body>Request Refused</body></html>")
            return
        try:
            cid = int(q.get("customerId", ""))
        except ValueError:
            self._send(500, "<html><body>java.lang.NumberFormatException</body></html>")
            return
        status = "Failed"
        if q.get("action", "").lower() == "rds_file_upload":
            name = "null-%s-%s.7z" % (comp, conn)
            path = (SCRREC.format(cid=cid) + "/" + name).replace("\\", "/")
            path = path.split("\x00", 1)[0]  # old JRE: native path stops at NUL
            dest = posixpath.normpath(path)
            time.sleep(WRITE_DELAY)
            FILES[dest] = data
            if hashlib.md5(data).hexdigest() == q.get("checkSumValue", "").lower():
                status = "Success"
        self._send(200, "", extra={"Upload_Status": status})

    def do_GET(self):
        path = urlsplit(self.path).path
        if path == "/configurations.do":
            self._send(200, '<title>ManageEngine Desktop Central 9</title>'
                            '<input type="hidden" name="buildNum" value="91084">')
            return
        dest = posixpath.normpath(WEBROOT + path)
        if not dest.startswith(WEBROOT + "/") or dest not in FILES:
            self._send(404, "<html><body>404 Not Found</body></html>")
            return
        src = FILES[dest].decode("utf-8", "replace")
        if MODE == "vuln" and dest.endswith(".jsp"):
            out = ""
            m = JSP_PRINT_RE.search(src)
            if m:
                out = "NOCTIS%dEND" % (int(m.group(1)) + int(m.group(2)))
            if ".delete()" in src:
                FILES.pop(dest, None)
            self._send(200, out)
        else:
            self._send(200, src, ct="text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
