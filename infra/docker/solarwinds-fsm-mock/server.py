#!/usr/bin/env python3
"""Mock SolarWinds Firewall Security Manager (FSM) Change Advisor — session
username injection through userlogin.jsp and unchecked upload through
settings-new.jsp (CVE-2015-2284, fixed in FSM 6.6.5 HotFix1).

The Change Advisor web application lives under /fsm/:
  userlogin.jsp?username=X  — answers "Authentication Not implemented yet" and
                              (vulnerable) stores X as the session's username.
  requesthome.jsp           — "Logged in as: <username>" for a logged-in
                              session, else a redirect to login.jsp.
  settings-new.jsp?action=uploadFile (POST, multipart "file" part) — for a
                              logged-in session, writes the file under
                              reports/tickets/<filename> without sanitising the
                              name, so ../../jsp/<name>.jsp lands in the jsp
                              directory served at /fsm/<name>.jsp. The file is
                              not a spreadsheet, so the page answers with a
                              java.lang.NoClassDefFoundError error.

Modes (FSM_MODE):
  vuln        — all of the above; a stored .jsp is "executed" on GET: the mock
                evaluates the `out.print("NOCTIS" + (A + B) + "END")` line the
                way Jasper would and honours the self-delete (`.delete()`).
  static      — vulnerable session handling and upload, but stored files are
                served as plain text (no JSP engine): the GET returns the source.
  noupload    — vulnerable session handling, the upload is refused (403).
  anysession  — requesthome.jsp shows "Logged in as: admin" for any cookie
                (honeypot / static page): the forged-cookie control keeps it clean.
  patched     — HotFix1: userlogin.jsp no longer puts the username into the
                session, so requesthome.jsp redirects to the login page.
"""
import os
import posixpath
import re
import secrets
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

MODE = os.environ.get("FSM_MODE", "patched")

SESSIONS = {}  # JSESSIONID -> username (None when not logged in)
FILES = {}  # "/fsm/jsp/<name>" -> bytes

JSP_PRINT_RE = re.compile(
    r'out\.print\(\s*"NOCTIS"\s*\+\s*\(\s*(\d+)\s*\+\s*(\d+)\s*\)\s*\+\s*"END"\s*\)'
)

HOME_PAGE = (
    "<html><head><title>SolarWinds FSM Change Advisor</title></head><body>"
    '<div id="header">SolarWinds FSM Change Advisor'
    '<span class="user">Logged in as: {user}</span>'
    '<a href="logout.jsp">Logout</a></div></body></html>'
)

UPLOAD_ERROR = (
    "<html><body><h2>Error</h2><pre>java.lang.NoClassDefFoundError: "
    "org/apache/poi/hssf/usermodel/HSSFWorkbook</pre></body></html>"
)


class Handler(BaseHTTPRequestHandler):
    server_version = "Jetty(6.1.x)"
    sys_version = ""

    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", extra=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _sid(self):
        m = re.search(r"JSESSIONID=([^;\s]+)", self.headers.get("Cookie", ""))
        return m.group(1) if m else None

    def _user(self):
        if MODE == "anysession":
            return "admin"
        sid = self._sid()
        return SESSIONS.get(sid) if sid else None

    def _to_login(self):
        self._send(302, "", extra={"Location": "/fsm/login.jsp"})

    def _not_found(self, path):
        self._send(404, "<html><body><h2>HTTP ERROR: 404</h2><pre>NOT_FOUND %s</pre></body></html>" % path)

    def do_GET(self):
        url = urlsplit(self.path)
        path = url.path
        if path == "/fsm/login.jsp":
            self._send(200, "<html><head><title>SolarWinds FSM Change Advisor</title></head>"
                            "<body><form action=\"j_security_check\"></form></body></html>")
            return
        if path == "/fsm/userlogin.jsp":
            sid = self._sid()
            extra = {}
            if not sid or sid not in SESSIONS:
                sid = secrets.token_hex(8).upper() + ".node0"
                SESSIONS[sid] = None
                extra["Set-Cookie"] = "JSESSIONID=%s; Path=/fsm" % sid
            name = parse_qs(url.query).get("username", [""])[0]
            if MODE != "patched" and name:
                SESSIONS[sid] = name
            self._send(200, "<html><body>Authentication Not implemented yet</body></html>", extra=extra)
            return
        if path == "/fsm/requesthome.jsp":
            user = self._user()
            if user is None:
                self._to_login()
            else:
                self._send(200, HOME_PAGE.format(user=user))
            return
        if path.startswith("/fsm/") and path.endswith(".jsp"):
            key = "/fsm/jsp/" + posixpath.basename(path)
            if key not in FILES:
                self._not_found(path)
                return
            src = FILES[key].decode("utf-8", "replace")
            if MODE == "vuln":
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
        url = urlsplit(self.path)
        n = int(self.headers.get("Content-Length") or 0)
        data = self.rfile.read(n) if n else b""
        if url.path != "/fsm/settings-new.jsp":
            self._not_found(url.path)
            return
        if self._user() is None:
            self._to_login()
            return
        if parse_qs(url.query).get("action", [""])[0] != "uploadFile":
            self._send(200, "<html><body>Settings</body></html>")
            return
        if MODE not in ("vuln", "static"):
            self._send(403, "<html><body><h2>HTTP ERROR: 403</h2></body></html>")
            return
        m = re.search(r"boundary=([^;\s]+)", self.headers.get("Content-Type", ""))
        if not m:
            self._send(400, "Bad request")
            return
        fname, content = None, None
        for part in data.split(b"--" + m.group(1).encode()):
            head, sep, body = part.partition(b"\r\n\r\n")
            if not sep:
                continue
            if body.endswith(b"\r\n"):
                body = body[:-2]
            hm = re.search(rb'name="file"; filename="([^"]*)"', head)
            if hm:
                fname, content = hm.group(1).decode().replace("\\", "/"), body
        if not fname or content is None:
            self._send(400, "Bad request")
            return
        # Uploads go to reports/tickets/<filename>, name not sanitised.
        key = posixpath.normpath("/fsm/reports/tickets/" + fname)
        FILES[key] = content
        self._send(500, UPLOAD_ERROR)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
