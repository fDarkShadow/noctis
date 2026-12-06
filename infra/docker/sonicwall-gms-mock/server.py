#!/usr/bin/env python3
"""Mock Dell SonicWALL GMS / ViewPoint / UMA — /appliance/ skipSessionCheck
authentication bypass + file_system/uploadFile JSP upload (CVE-2013-1359).

Endpoints (POST /appliance/applianceMainPage):
  action=show_diagnostics&task=search&item=application_log
        → HTML <SELECT> of Tomcat log files: <OPTION VALUE="<install>logs\\...">
  multipart action=file_system, task=uploadFile, searchFolder=<dir>, file part
        → writes <dir>/<filename>, empty 200 body (as the real servlet)
GET /appliance/<file> serves files written under <install>webapps/appliance.

Modes (SONICWALL_GMS_MODE):
  vuln     — skipSessionCheck=1 skips the session check; a .jsp under the
             appliance web app is "executed" on GET: the mock evaluates the
             `out.print("NOCTIS" + (A + B) + "END")` line as Tomcat would and
             honours the self-delete (`.delete()`).
  static   — bypass works and the file is written, but served as plain text
             (no JSP engine / upload blocked from running): exercises the
             feed's QoD 75 bypass-only branch.
  patched  — skipSessionCheck ignored: every /appliance/ POST without a
             session gets the login page (which carries a language <OPTION>
             list, so the feed must key on the log list, not on <OPTION>).
SONICWALL_GMS_OS=windows reports a C:\\GMSVP\\Tomcat\\ install (backslashes).
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

MODE = os.environ.get("SONICWALL_GMS_MODE", "patched")
WINDOWS = os.environ.get("SONICWALL_GMS_OS", "linux") == "windows"

if WINDOWS:
    INSTALL = "C:\\GMSVP\\Tomcat\\"
    SEP = "\\"
else:
    INSTALL = "/opt/GMSVP/Tomcat/"
    SEP = "/"
WEBAPP = INSTALL + "webapps" + SEP + "appliance"

# normalised path -> bytes; a tiny in-memory filesystem
FILES = {}

JSP_PRINT_RE = re.compile(
    r'out\.print\(\s*"NOCTIS"\s*\+\s*\(\s*(\d+)\s*\+\s*(\d+)\s*\)\s*\+\s*"END"\s*\)'
)

LOGIN_PAGE = """<html><head><title>SonicWALL Universal Management Suite - Login</title></head>
<body><form method="post" action="/sgms/auth">
<input name="user"><input type="password" name="password">
<select name="lang"><OPTION VALUE="en">English</OPTION><OPTION VALUE="ja">Japanese</OPTION></select>
</form></body></html>"""


def norm(path):
    """Collapse repeated separators (Java File does the same)."""
    path = path.replace("\\", "/") if WINDOWS else path
    return re.sub(r"/+", "/", path)


def log_list():
    opts = "".join(
        '<OPTION VALUE="%slogs%s%s">%s</OPTION>\n' % (INSTALL, SEP, n, n)
        for n in ("catalina.out", "localhost_access_log.txt", "gms_application.log")
    )
    return (
        "<html><head><title>SonicWALL Universal Management Suite</title></head><body>\n"
        '<form name="diag"><SELECT name="logFile" size="10" style="width:500px">\n'
        + opts
        + "</SELECT></form></body></html>"
    )


def parse_multipart(ctype, data):
    m = re.search(r"boundary=([^;\s]+)", ctype or "")
    if not m:
        return {}, None, None
    bnd = b"--" + m.group(1).encode()
    fields, fname, content = {}, None, None
    for part in data.split(bnd):
        if b"\r\n\r\n" not in part:
            continue
        head, body = part.split(b"\r\n\r\n", 1)
        if body.endswith(b"\r\n"):
            body = body[:-2]
        head = head.decode("utf-8", "replace")
        nm = re.search(r'name="([^"]*)"', head)
        fn = re.search(r'filename="([^"]*)"', head)
        if fn:
            fname, content = fn.group(1), body
        elif nm:
            fields[nm.group(1)] = body.decode("utf-8", "replace")
    return fields, fname, content


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Server", "Apache-Coyote/1.1")
        self.end_headers()
        self.wfile.write(body)

    def _body(self):
        n = int(self.headers.get("Content-Length") or 0)
        return self.rfile.read(n) if n else b""

    def do_POST(self):
        u = urlsplit(self.path)
        data = self._body()
        if u.path != "/appliance/applianceMainPage":
            self._send(404, "<html><body>404 Not Found</body></html>")
            return
        q = parse_qs(u.query)
        bypass = MODE in ("vuln", "static") and q.get("skipSessionCheck") == ["1"]
        if not bypass:
            self._send(200, LOGIN_PAGE)
            return
        ctype = self.headers.get("Content-Type", "")
        if ctype.startswith("multipart/form-data"):
            fields, fname, content = parse_multipart(ctype, data)
            if (
                fields.get("action") == "file_system"
                and fields.get("task") == "uploadFile"
                and fields.get("searchFolder")
                and fname
            ):
                FILES[norm(fields["searchFolder"] + SEP + fname)] = content
            self._send(200, "")
            return
        form = {k: v[0] for k, v in parse_qs(data.decode("utf-8", "replace")).items()}
        if form.get("action") == "show_diagnostics" and form.get("item") == "application_log":
            self._send(200, log_list())
            return
        self._send(200, "<html><body>Appliance</body></html>")

    def do_GET(self):
        path = urlsplit(self.path).path
        if path == "/":
            self._send(200, LOGIN_PAGE)
            return
        if path.startswith("/appliance/") and ".." not in path:
            dest = norm(WEBAPP + SEP + path[len("/appliance/"):])
            if dest in FILES:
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
                return
        self._send(404, "<html><body>404 Not Found</body></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
