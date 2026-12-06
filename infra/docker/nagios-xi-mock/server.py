#!/usr/bin/env python3
"""Nagios XI < 5.4.13 NagiosQL mock (CVE-2018-10735 / CVE-2018-10736 / CVE-2018-8733).

Vuln (5.4.12): the NagiosQL admin pages send the login redirect but keep running
(no exit after header()), so the 302 response carries the page output.
commandline.php (`cname`) and info.php (`key1`) put the parameter unescaped into
a single-column SELECT whose value is echoed. The mock emulates that query: a
`' union select concat(md5(<N>))#` injection makes the "database" return md5(<N>)
— the digest is computed here from the operand, it never appears in the request.

NAGIOSXI_MODE=vuln_info: commandline.php answers 403, only info.php is
injectable (tests the feed's info.php fallback).

CVE-2013-6875 (< 2012R2.4): /nagiosql/index.php login concatenates tfPassword
into the query; `') OR 1=1 limit 1;-- ` logs in (302 + session), `OR 1=2` does not.
/nagiosql/admin.php answers 200 "Core Config Manager" only for a logged-in
session cookie, otherwise 302 to the login form. Patched mode keeps the login
form but never authenticates an injected password.

Patched (5.4.13): unauthenticated requests are refused with 403 Forbidden. The
403 page reflects the requested URI (HTML-escaped) to prove that plain
reflection of the payload does not satisfy the feed.
"""
import hashlib
import html
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs

from mocklib import serve

MODE = os.environ.get("NAGIOSXI_MODE", "patched")
# vuln_info (inventory container_env): commandline.php refused, info.php injectable
# — exercises the feed's second (CVE-2018-10736) branch.
VULN_MODE = MODE in ("vuln", "vuln_info")

# Stand-in rows of tbl_command / tbl_info (what a legit lookup would return).
COMMANDS = {"1": "$USER1$/check_ping -H $HOSTADDRESS$ -w 3000.0,80% -c 5000.0,100% -p 5"}
INFOTEXT = {"common": "Common help text"}

UNION_MD5 = re.compile(r"^'\s*union\s+select\s+concat\(\s*md5\(\s*(\d+)\s*\)\s*\)\s*(#|--\s)", re.I)


def fake_select(value, table):
    """Emulate `SELECT col FROM table WHERE key='<value>'` with the value unescaped."""
    m = UNION_MD5.match(value)
    if m:
        return hashlib.md5(m.group(1).encode()).hexdigest()
    if "'" in value:
        return None  # broken query → getFieldData() returns false
    return table.get(value)





SESSIONS = {}  # cookie value -> logged in?
LOGIN_FORM = ("<html><head><title>NagiosQL</title></head><body><form method='post'>"
              "<input name='tfUsername'><input type='password' name='tfPassword'>"
              "<input type='submit' name='Submit'></form></body></html>")
INJECT_TRUE = re.compile(r"'\)\s*or\s+1\s*=\s*1\b", re.I)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", extra=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parts = urlsplit(self.path)
        qs = parse_qs(parts.query, keep_blank_values=True)
        path = parts.path

        if path in ("/nagiosql/admin/commandline.php", "/nagiosql/admin/info.php"):
            if not VULN_MODE or (MODE == "vuln_info" and path.endswith("commandline.php")):
                self._send(403, "<html><body><h1>Forbidden</h1><p>You don't have "
                                "permission to access %s on this server.</p></body></html>"
                           % html.escape(self.path))
                return
            if path.endswith("commandline.php"):
                val = qs.get("cname", [""])[0]
                out = fake_select(val, COMMANDS) if val else None
            else:
                val = qs.get("key1", [""])[0]
                out = fake_select(val, INFOTEXT) if val else None
            # Login redirect without exit(): the page output still follows.
            self._send(302, (out if out else "&nbsp;"),
                       extra={"Location": "/nagiosxi/login.php"})
            return

        if path == "/nagiosql/index.php":
            sid = "NQL%d" % (len(SESSIONS) + 1)
            SESSIONS[sid] = False
            self._send(200, LOGIN_FORM, extra={"Set-Cookie": "PHPSESSID=%s; path=/" % sid})
            return

        if path == "/nagiosql/admin.php":
            m = re.search(r"PHPSESSID=([A-Za-z0-9]+)", self.headers.get("Cookie", ""))
            if m and SESSIONS.get(m.group(1)):
                self._send(200, "<html><head><title>Core Config Manager</title></head><body>"
                                "nagiosadmin <a href='logout.php'>Logout</a></body></html>")
            else:
                self._send(302, "", extra={"Location": "index.php"})
            return

        if path in ("/", "/nagiosxi/", "/nagiosxi/login.php"):
            self._send(200, "<html><head><title>Nagios XI</title></head><body>"
                            "<form>Login</form></body></html>")
            return

        self._send(404, "<html><body>404 Not Found</body></html>")

    def do_POST(self):
        if urlsplit(self.path).path == "/nagiosql/index.php":
            n = int(self.headers.get("Content-Length", "0") or 0)
            body = self.rfile.read(n).decode(errors="replace") if n else ""
            pw = parse_qs(body, keep_blank_values=True).get("tfPassword", [""])[0]
            m = re.search(r"PHPSESSID=([A-Za-z0-9]+)", self.headers.get("Cookie", ""))
            if VULN_MODE and m and m.group(1) in SESSIONS and INJECT_TRUE.match(pw):
                SESSIONS[m.group(1)] = True
                self._send(302, "", extra={"Location": "admin.php"})
            else:
                self._send(200, LOGIN_FORM)
            return
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
