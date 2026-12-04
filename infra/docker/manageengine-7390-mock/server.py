#!/usr/bin/env python3
"""Mock Zoho ManageEngine Desktop Central — AgentLogUploadServlet file upload
(CVE-2013-7390 / CVE-2014-5007).

The real servlet writes the POST body to
  <DC>/server/<customerId>/<domainName>/<computerName>/<filename>
without sanitising the parts or checking the caller. customerId=.. with
domainName=webapps and computerName=DesktopCentral resolves to the web
application root <DC>/webapps/DesktopCentral, served at "/".

Modes (DESKTOPCENTRAL_MODE):
  vuln     — writes the file; a .jsp in the web root is "executed" on GET: the
             mock evaluates the `out.print("NOCTIS" + (A + B) + "END")` line
             the way Tomcat would, and honours the self-delete (`.delete()`).
  static   — writes the file but serves it as plain text (no JSP engine):
             the GET returns the uploaded source, never the computed sum.
  patched  — build 80293+: the request still answers 200 with X-dc-header
             (unregistered agent silently ignored) but nothing is written.
Every response carries X-dc-header: yes, as on a real server.
"""
import os
import posixpath
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

MODE = os.environ.get("DESKTOPCENTRAL_MODE", "patched")

DC_HOME = "/dc"
UPLOAD_BASE = DC_HOME + "/server"
WEBROOT = DC_HOME + "/webapps/DesktopCentral"

# path -> bytes; a tiny in-memory filesystem
FILES = {}

JSP_PRINT_RE = re.compile(
    r'out\.print\(\s*"NOCTIS"\s*\+\s*\(\s*(\d+)\s*\+\s*(\d+)\s*\)\s*\+\s*"END"\s*\)'
)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-dc-header", "yes")
        self.end_headers()
        self.wfile.write(body)

    def _body(self):
        n = int(self.headers.get("Content-Length") or 0)
        return self.rfile.read(n) if n else b""

    def do_POST(self):
        u = urlsplit(self.path)
        data = self._body()
        if u.path != "/agentLogUploader":
            self._send(404, "Not found")
            return
        q = {k: v[0] for k, v in parse_qs(u.query, keep_blank_values=True).items()}
        parts = [q.get(k, "") for k in ("customerId", "domainName", "computerName", "filename")]
        if MODE in ("vuln", "static") and all(parts):
            dest = posixpath.normpath(posixpath.join(UPLOAD_BASE, *parts))
            FILES[dest] = data
        # Empty 200 body in every mode (the servlet answers the agent this way).
        self._send(200, "")

    def do_GET(self):
        path = urlsplit(self.path).path
        if path == "/configurations.do":
            self._send(200, '<title>ManageEngine Desktop Central 8</title>')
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
