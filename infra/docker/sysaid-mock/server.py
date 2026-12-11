#!/usr/bin/env python3
"""SysAid Help Desk mock — CVE-2015-2996 (getGfiUpgradeFile path traversal)
CVE-2015-2997 (getAgentLogFile error page quotes the accountId path in vuln mode)
and CVE-2015-2995 (unauthenticated POST to /rdslogs accepted in vuln mode, 401 when patched).

SYSAID_MODE=vuln     getGfiUpgradeFile joins the `fileName` parameter onto its
                     upgrade directory without canonicalising it, so a `../`
                     sequence escapes and the target file is returned.
SYSAID_MODE=patched  (15.2+) any fileName that leaves the upgrade directory is
                     rejected.

CVE-2014-9436: getRdsLogFile?fileName=//etc/passwd returns the file in vuln mode
(with the JSESSIONID issued by Login.jsp), 404 when patched.

SYSAID_OS=linux (default) serves /etc/passwd, under the default /sysaid context.
SYSAID_OS=windows    serves C:\\Windows\\win.ini, with SysAid deployed at the
                     web root (no /sysaid prefix) — exercises the second loop
                     item and the win.ini branch of the feed.
"""
import os
import posixpath
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs

from mocklib import serve  # provided by noctis/py-mock-base

VULN_MODE = os.environ.get("SYSAID_MODE", "patched") == "vuln"
WINDOWS = os.environ.get("SYSAID_OS", "linux") == "windows"
CONTEXT = "" if WINDOWS else "/sysaid"

SESSION = "A1B2C3D4E5F60718293A4B5C6D7E8F90"

# Upgrade directory the servlet reads from (7 levels deep, as on a default install).
UPGRADE_DIR = "/opt/sysaid/tomcat/webapps/sysaid/WEB-INF/upgrade"

PASSWD = (
    "root:x:0:0:root:/root:/bin/bash\n"
    "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
    "sysaid:x:1000:1000:SysAid:/opt/sysaid:/bin/bash\n"
)
WIN_INI = (
    "; for 16-bit app support\r\n"
    "[fonts]\r\n[extensions]\r\n[mci extensions]\r\n[files]\r\n[Mail]\r\nMAPI=1\r\n"
)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8", cookie=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        if cookie:
            self.send_header("Set-Cookie", cookie)
        self.end_headers()
        self.wfile.write(body)

    def _file(self, body, name):
        self.send_response(200)
        self.send_header("Content-Type", "application/octet-stream")
        self.send_header("Content-Disposition", f'attachment; filename="{name}"')
        body = body.encode()
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parts = urlsplit(self.path)
        if parts.path == CONTEXT + "/getGfiUpgradeFile":
            name = parse_qs(parts.query).get("fileName", [""])[0].replace("\\", "/")
            resolved = posixpath.normpath(posixpath.join(UPGRADE_DIR, name))
            if not resolved.startswith(UPGRADE_DIR + "/"):
                if not VULN_MODE:
                    self._send(400, "<html><body>Illegal file name</body></html>")
                    return
                if not WINDOWS and resolved == "/etc/passwd":
                    self._file(PASSWD, "passwd")
                    return
                if WINDOWS and resolved.lower() == "/windows/win.ini":
                    self._file(WIN_INI, "win.ini")
                    return
            self._send(404, "<html><body>File not found</body></html>")
        elif parts.path == CONTEXT + "/getRdsLogFile":
            # CVE-2014-9436: arbitrary file read, needs the session cookie of Login.jsp
            name = parse_qs(parts.query).get("fileName", [""])[0]
            cookie = self.headers.get("Cookie") or ""
            if VULN_MODE and "JSESSIONID=" + SESSION in cookie:
                if not WINDOWS and name == "//etc/passwd":
                    self._file(PASSWD, "passwd")
                    return
                if WINDOWS and name.lower() == "//windows/win.ini":
                    self._file(WIN_INI, "win.ini")
                    return
            self._send(404, "<html><body>File not found</body></html>")
        elif parts.path == CONTEXT + "/Login.jsp":
            self._send(200, "<html><head><title>SysAid Help Desk Software</title></head>"
                            "<body>SysAid Login</body></html>",
                       cookie="JSESSIONID=" + SESSION + "; Path=/; HttpOnly")
        elif parts.path in ("/", CONTEXT + "/"):
            self._send(200, "<html><head><title>SysAid Help Desk Software</title></head>"
                            "<body>SysAid Login</body></html>")
        else:
            self._send(404, "<html><body>Not found</body></html>")

    def do_POST(self):
        parts = urlsplit(self.path)
        # CVE-2015-2997: getAgentLogFile builds a path from accountId; vuln mode
        # reports the failing path (traversal included) in its error page
        if parts.path == CONTEXT + "/getAgentLogFile":
            length = int(self.headers.get("Content-Length") or 0)
            if length:
                self.rfile.read(length)
            account = parse_qs(parts.query).get("accountId", [""])[0]
            if VULN_MODE:
                self._send(500, "<html><body><h1>Internal Error No#1</h1>"
                                "<p>java.io.FileNotFoundException: /opt/sysaid/logs/agents/"
                                + account + "/log.txt (No such file or directory)</p></body></html>")
            else:
                self._send(500, "<html><body><h1>Internal Error No#1</h1></body></html>")
            return
        # CVE-2015-2995: rdslogs servlet writes the POST body without authentication
        if parts.path == CONTEXT + "/rdslogs":
            length = int(self.headers.get("Content-Length") or 0)
            if length:
                self.rfile.read(length)
            if VULN_MODE:
                self._send(200, "")
            else:
                self._send(401, "<html><body>Unauthorized</body></html>")
            return
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
