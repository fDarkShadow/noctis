#!/usr/bin/env python3
"""cPanel & WHM (cpsrvd) mock for CVE-2026-41940.

Session flow modelled on the published research (watchTowr, Assetnote/SL Cyber):
  GET /openid_connect/cpanelid  -> 307 to https://<canonical host>:2087/... (or, when the
                                   Host is already canonical, to the cPanelID provider)
  GET /login                    -> login page + Set-Cookie
                                   whostmgrsession=%3a<random name>%2c<32 hex ob>
  GET /  (Basic auth + cookie)  -> 307 Location /cpsess<10 digits>/ (random per login);
                                   a request whose Host is not the canonical name gets a
                                   307 to the canonical host instead.
                                   vuln: when the cookie has no ",<ob>" tail the password
                                   is stored raw, so its CR/LF-separated key=value lines
                                   become session keys. patched: the password is kept
                                   as one opaque value.
  GET /cpsessN/ (cookie)        -> 401 login page; msg_code:[expired_session] when the
                                   session has expired=1, else msg_code:[invalid_session].
Only sessions this mock issued are recognised (random names, unknown -> no session).

CPANEL_MODE=vuln|patched. CPANEL_CANONICAL=<name> sets the canonical host (default
whm.noctis.test; 127.0.0.1 = a scan that already uses it, where cpanelid redirects to the
external identity provider instead). CPANEL_PROXY_ONLY=1 serves WHM only under
/___proxy_subdomain_whm (cPanel's Apache vhost ProxyPass) and 404s the direct paths.
"""
import base64
import os
import re
import secrets
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote, urlparse

from mocklib import serve

VULN_MODE = os.environ.get("CPANEL_MODE", "patched") == "vuln"
PROXY_ONLY = os.environ.get("CPANEL_PROXY_ONLY", "0") == "1"
PROXY_PREFIX = "/___proxy_subdomain_whm"
CANONICAL = os.environ.get("CPANEL_CANONICAL", "whm.noctis.test")

SESSIONS = {}  # name (":xxxx") -> {"ob": hex, "token": str|None, keys...}
LOCK = threading.Lock()

LOGIN_PAGE = """<!DOCTYPE html>
<html><head><title>WHM Login</title></head>
<body class="whm"><div id="login-wrapper">
<form id="login_form" action="/login/" method="post">
<input name="user" id="user"><input name="pass" id="pass" type="password">
</form>
<!-- {msg} -->
</div></body></html>
"""


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "cpsrvd/11.110.0.96"
    sys_version = ""

    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8", headers=()):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        for k, v in headers:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)
        self.close_connection = True

    def _route(self):
        path = urlparse(self.path).path
        if PROXY_ONLY:
            if not path.startswith(PROXY_PREFIX):
                return None
            path = path[len(PROXY_PREFIX):] or "/"
        elif path.startswith(PROXY_PREFIX):
            return None
        return path

    def _host_ok(self):
        host = (self.headers.get("Host") or "").split(":")[0].lower()
        return host == CANONICAL

    def _cookie(self):
        m = re.search(r"whostmgrsession=([^;]+)", self.headers.get("Cookie", ""))
        if not m:
            return None, None
        val = unquote(m.group(1))
        name, _, ob = val.partition(",")
        return name, ob

    def _redirect(self, location):
        body = ('<html><head><META HTTP-EQUIV="refresh" CONTENT="2;URL=%s">'
                "</head><body></body></html>" % location)
        self._send(307, body, headers=[("Location", location)])

    def do_GET(self):
        path = self._route()
        if path is None:
            self._send(404, "Not Found", "text/plain")
            return
        prefix = PROXY_PREFIX if PROXY_ONLY else ""

        if path == "/openid_connect/cpanelid":
            if self._host_ok():
                # Right host already: the real cPanelID flow goes to the identity provider.
                self._redirect("https://auth.cpanel.net/openid/authorize?client_id=noctis")
            else:
                self._redirect("https://%s:2087/openid_connect/cpanelid" % CANONICAL)
            return

        if path in ("/login", "/login/"):
            name = ":" + secrets.token_urlsafe(12).replace("-", "_")
            ob = secrets.token_hex(16)
            with LOCK:
                SESSIONS[name] = {"ob": ob, "token": None}
            cookie = "whostmgrsession=%s; HttpOnly; path=/; port=2087; secure" % (
                name.replace(":", "%3a") + "%2c" + ob)
            # The session cookie is NOT the last Set-Cookie header.
            self._send(200, LOGIN_PAGE.format(msg="msg_code:[]"), headers=[
                ("Set-Cookie", cookie),
                ("Set-Cookie", "whostmgrrelogin=no; HttpOnly; path=/; port=2087; secure"),
            ])
            return

        if path == "/":
            auth = self.headers.get("Authorization", "")
            if not auth.startswith("Basic "):
                self._send(200, LOGIN_PAGE.format(msg="msg_code:[]"))
                return
            if not self._host_ok():
                self._redirect("https://%s:2087/" % CANONICAL)
                return
            name, ob = self._cookie()
            with LOCK:
                sess = SESSIONS.get(name)
                if sess is None:
                    self._send(401, LOGIN_PAGE.format(msg="msg_code:[invalid_session]"))
                    return
                try:
                    raw = base64.b64decode(auth[6:])
                except Exception:
                    raw = b""
                _, _, password = raw.partition(b":")
                if VULN_MODE and not ob:
                    # Unencoded password written to the session file: every CR/LF
                    # separated key=value line becomes a session key.
                    lines = re.split(rb"\r?\n", password)
                    sess["pass"] = lines[0]
                    for line in lines[1:]:
                        k, eq, v = line.partition(b"=")
                        if eq:
                            sess[k.decode("latin-1")] = v.decode("latin-1")
                else:
                    sess["pass"] = password
                token = "cpsess%010d" % secrets.randbelow(10 ** 10)
                sess["token"] = token
            self._redirect("%s/%s/" % (prefix, token))
            return

        m = re.match(r"^/(cpsess\d{10})/", path)
        if m:
            name, ob = self._cookie()
            with LOCK:
                sess = SESSIONS.get(name)
                ok = sess is not None and ob == sess["ob"] and sess["token"] == m.group(1)
                expired = ok and sess.get("expired") == "1"
            if expired:
                self._send(401, LOGIN_PAGE.format(msg="msg_code:[expired_session]"))
            else:
                self._send(401, LOGIN_PAGE.format(msg="msg_code:[invalid_session]"))
            return

        self._send(404, "Not Found", "text/plain")

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0) or 0)
        if length:
            self.rfile.read(length)
        path = self._route()
        if path in ("/login", "/login/"):
            self._send(401, '{"status":0,"message":"see_login_log"}', "application/json")
            return
        self._send(404, "Not Found", "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
