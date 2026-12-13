#!/usr/bin/env python3
"""TestLink gettprojectnodes.php root_node SQL injection mock (no CVE).

TESTLINK_SQLI_MODE
  vuln     firstLogin.php creates a user, login.php sets a session cookie, a UNION SELECT root_node returns its value
  patched  root_node is escaped: the union text is never executed
  blanket  honeypot: the marker text is in every gettprojectnodes.php answer
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote_plus, urlsplit

from mocklib import serve

MODE = os.environ.get("TESTLINK_SQLI_MODE", "patched")
BASES = ("/testlink",)
USERS = {}
MARKER = "SQL-Injection-Test"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", cookie=None):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        if cookie:
            self.send_header("Set-Cookie", cookie + "; path=/; HttpOnly")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _path(self):
        u = urlsplit(self.path)
        p = u.path
        for b in BASES:
            if p.startswith(b + "/"):
                p = p[len(b):]
        return p, u.query

    def do_POST(self):
        p, _ = self._path()
        n = int(self.headers.get("Content-Length") or 0)
        form = parse_qs(self.rfile.read(n).decode(errors="replace"))
        if p == "/firstLogin.php":
            lg = (form.get("login") or [""])[0]
            if lg and form.get("password") and MODE != "patched":
                USERS[lg] = form["password"][0]
                return self._send(200, "<script>location.href='login.php';</script>")
            return self._send(404, "Not found")
        if p == "/login.php":
            lg = (form.get("tl_login") or [""])[0]
            pw = (form.get("tl_password") or [""])[0]
            if USERS.get(lg) == pw and lg:
                return self._send(200, "<script>location.href='lib/general/mainPage.php';</script>",
                                  cookie="TESTLINK1920TESTLINK_USER_AUTH_COOKIE=abc123")
            return self._send(200, "Login failed")
        return self._send(404, "Not found")

    def do_GET(self):
        p, q = self._path()
        if p != "/lib/ajax/gettprojectnodes.php":
            return self._send(404, "Not found")
        if MODE == "blanket":
            return self._send(200, "[{'text':'%s'}]" % MARKER)
        if "abc123" not in (self.headers.get("Cookie") or ""):
            return self._send(200, "Session expired")
        root = unquote_plus((parse_qs(q, keep_blank_values=True).get("root_node") or [""])[0])
        m = re.search(r"union\s+select\s+0x([0-9a-f]+)", root, re.I)
        if MODE == "vuln" and m:
            return self._send(200, "[{'text':'%s'}]" % bytes.fromhex(m.group(1)).decode())
        self._send(200, "[]")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
