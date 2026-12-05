#!/usr/bin/env python3
"""Mock Zoho ManageEngine Desktop Central — unauthenticated JSP upload through
StatusUpdateServlet (CVE-2014-5005) and MDMLogUploaderServlet (CVE-2014-5006).

  POST /statusUpdate?actionToCall=LFU&customerId=<n>&fileName=<name>&configDataID=1
       writes the body to <upload dir>/<fileName>; the upload directory sits six
       levels below the web application root, so fileName=../../../../../../x.jsp
       lands in <DC>/webapps/DesktopCentral (served at "/").
  POST /mdm/mdmLogUploader?filename=<name>
       writes the body to <DC>/mdm/logs/upload/<filename>; on Windows "\\" is a
       path separator, so ..\\..\\..\\webapps\\DesktopCentral\\x.jsp lands in
       the web root too.

Modes (DESKTOPCENTRAL_MODE):
  vuln     — both servlets write the file; a .jsp in the web root is "executed"
             on GET: the mock evaluates the `out.print("NOCTIS" + (A + B) +
             "END")` line the way Tomcat would and honours the self-delete
             (`.delete()`).
  vuln_mdm — only the mdmLogUploader servlet is exploitable (statusUpdate
             refuses ".."): exercises the CVE-2014-5006 branch on its own.
  static   — writes the file but serves it as plain text (no JSP engine): the
             GET returns the uploaded source, never the computed sum.
  patched  — build 90055+: the requests still answer 200 but a fileName /
             filename holding ".." is refused and nothing is written.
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
WEBROOT = DC_HOME + "/webapps/DesktopCentral"
LFU_BASE = WEBROOT + "/server-data/{cid}/lfu/{cfg}/files/tmp"   # 6 levels below WEBROOT
MDM_BASE = DC_HOME + "/mdm/logs/upload"                          # 3 levels below DC_HOME

FILES = {}  # path -> bytes; a tiny in-memory filesystem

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

    def _store(self, base, name, data, servlet):
        name = name.replace("\\", "/")          # Windows separator
        writable = MODE in ("vuln", "static") or (MODE == "vuln_mdm" and servlet == "mdm")
        if not writable or not name:
            return
        dest = posixpath.normpath(posixpath.join(base, name))
        FILES[dest] = data

    def do_POST(self):
        u = urlsplit(self.path)
        data = self._body()
        q = {k: v[0] for k, v in parse_qs(u.query, keep_blank_values=True).items()}
        if u.path == "/statusUpdate":
            if q.get("actionToCall") == "LFU":
                cid = q.get("customerId", "")
                base = LFU_BASE.format(cid=cid or "0", cfg=q.get("configDataID", "0") or "0")
                self._store(base, q.get("fileName", ""), data, "lfu")
            self._send(200, "success" if MODE != "patched" else "")
            return
        if u.path == "/mdm/mdmLogUploader":
            self._store(MDM_BASE, q.get("filename", ""), data, "mdm")
            self._send(200, "")
            return
        self._send(404, "Not found")

    def do_GET(self):
        path = urlsplit(self.path).path
        if path == "/configurations.do":
            self._send(200, '<title>ManageEngine Desktop Central 9</title>'
                            '<input type="hidden" id="buildNum" value="%s"/>'
                            % ("90054" if MODE != "patched" else "90055"))
            return
        dest = posixpath.normpath(WEBROOT + path)
        if not dest.startswith(WEBROOT + "/") or dest not in FILES:
            self._send(404, "<html><body>404 Not Found</body></html>")
            return
        src = FILES[dest].decode("utf-8", "replace")
        if MODE in ("vuln", "vuln_mdm") and dest.endswith(".jsp"):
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
