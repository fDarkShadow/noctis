#!/usr/bin/env python3
"""Mock Novell ZENworks Configuration Management — UploadServlet arbitrary
file write through the "uid" parameter (CVE-2015-0779, fixed in ZCM 11.3.2).

POST /zenworks/UploadServlet?uid=<dir>&filename=<name> stores the raw request
body as <temp dir>/<uid>/<name>. Vulnerable builds join "uid" without a
traversal check, so "../" walks out of the temp directory; a file landing in
the Tomcat webapps tree is served by the web application, where Tomcat
compiles and runs a .jsp.

Modes (ZCM_MODE):
  vuln      — Linux install: the temp dir sits three levels deep, so the
              absolute prefix ../../../opt/novell/zenworks/share/tomcat/webapps/
              reaches the webapps tree. A .jsp under /zenworks/ is "executed":
              the mock evaluates the out.print("NOCTIS" + (A + B) + "END")
              line the way Jasper would and honours the self-delete.
  vuln_rel  — other install layout: the temp dir is <tomcat>/temp, so only the
              relative ../webapps/ prefix reaches the webapps tree (the
              absolute prefix writes outside it).
  static    — vulnerable write, but the web application serves the file as
              plain text (no JSP engine): the computed sum never comes back.
  patched   — 11.3.2: "uid" is reduced to its last path element, so the file
              stays under the temp dir and is never served.
"""
import os
import posixpath
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

MODE = os.environ.get("ZCM_MODE", "patched")

WEBAPPS = "/opt/novell/zenworks/share/tomcat/webapps"
TEMP = {
    "vuln": "/var/opt/zenworks",
    "static": "/var/opt/zenworks",
    "patched": "/var/opt/zenworks",
    "vuln_rel": "/opt/novell/zenworks/share/tomcat/temp",
}.get(MODE, "/var/opt/zenworks")

FILES = {}  # absolute path -> bytes

JSP_PRINT_RE = re.compile(
    r'out\.print\(\s*"NOCTIS"\s*\+\s*\(\s*(\d+)\s*\+\s*(\d+)\s*\)\s*\+\s*"END"\s*\)'
)

UPLOAD_PAGE = (
    "<html><head><title>ZENworks File Upload Servlet</title></head><body>"
    "<h2>ZENworks File Upload Servlet</h2>"
    "<p>This servlet accepts file uploads from ZENworks agents.</p>"
    "</body></html>"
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

    def _not_found(self, path):
        self._send(404, "<html><body><h1>HTTP Status 404 - %s</h1></body></html>" % path)

    def do_GET(self):
        path = urlsplit(self.path).path
        if path == "/zenworks/UploadServlet":
            self._send(200, UPLOAD_PAGE)
            return
        if path.startswith("/zenworks/"):
            key = posixpath.normpath(WEBAPPS + path)
            if key not in FILES:
                self._not_found(path)
                return
            src = FILES[key].decode("utf-8", "replace")
            if MODE in ("vuln", "vuln_rel") and key.endswith(".jsp"):
                out = ""
                m = JSP_PRINT_RE.search(src)
                if m:
                    out = "NOCTIS%dEND" % (int(m.group(1)) + int(m.group(2)))
                if ".delete()" in src:
                    FILES.pop(key, None)
                self._send(200, out)
            else:
                self._send(200, src, ct="text/plain")
            return
        self._not_found(path)

    def do_POST(self):
        u = urlsplit(self.path)
        n = int(self.headers.get("Content-Length") or 0)
        data = self.rfile.read(n) if n else b""
        if u.path != "/zenworks/UploadServlet":
            self._not_found(u.path)
            return
        q = parse_qs(u.query)
        uid = q.get("uid", [""])[0]
        fname = posixpath.basename(q.get("filename", [""])[0])
        if not uid or not fname:
            self._send(200, "<response><status>failure</status></response>", ct="text/xml")
            return
        if MODE == "patched":
            uid = posixpath.basename(uid.rstrip("/")) or "upload"
        key = posixpath.normpath(posixpath.join(TEMP, uid, fname))
        FILES[key] = data
        self._send(200, "<response><status>success</status></response>", ct="text/xml")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
