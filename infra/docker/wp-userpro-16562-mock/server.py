#!/usr/bin/env python3
"""Mock for CVE-2017-16562 — WordPress UserPro plugin `?up_auto_log=true` auth bypass.

VULN mode (UserPro <= 4.9.17): any front-end request carrying `up_auto_log=true` gets
the cookies wp_set_auth_cookie() issues for the `admin` account — the auth cookie twice
(paths /wp-content/plugins and /wp-admin; `wordpress_sec_` over HTTPS) and the
`wordpress_logged_in_` cookie — exactly as WordPress emits them.

PATCHED mode (UserPro 4.9.17.1+): the parameter is ignored, no cookie is issued.

Both modes model a real WordPress back end: /wp-admin/profile.php only opens for a
session the server itself issued (otherwise 302 to wp-login.php), and
/wp-login.php?action=logout with the admin-bar nonce destroys that session.
"""
import hashlib
import os
import re
import secrets
import ssl
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN_MODE = os.environ.get("USERPRO_MODE", "patched") == "vuln"

COOKIEHASH = hashlib.md5(b"http://wordpress.local").hexdigest()
BASES = ("", "/wordpress", "/blog")
SESSIONS = {}  # token -> logout nonce


def _base_of(path, suffix):
    for b in BASES:
        if path == b + suffix:
            return b
    return None


class Handler(BaseHTTPRequestHandler):
    server_version = "Apache"
    sys_version = ""

    def log_message(self, *args):
        pass

    def _https(self):
        return isinstance(self.connection, ssl.SSLSocket)

    def _send(self, code, body, ct="text/html; charset=UTF-8", headers=()):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _session(self):
        """Return the token of a valid admin session carried by the Cookie header."""
        auth = "wordpress_sec_" if self._https() else "wordpress_"
        cookies = self.headers.get("Cookie", "")
        m = re.search(r"(?:^|;\s*)%s%s=admin%%7C\d+%%7C([0-9A-Za-z]+)%%7C" % (auth, COOKIEHASH), cookies)
        if m and m.group(1) in SESSIONS:
            return m.group(1)
        return None

    def _login_cookies(self, base):
        token = secrets.token_hex(21)
        SESSIONS[token] = secrets.token_hex(5)
        exp = int(time.time()) + 172800
        sec = self._https()
        auth_name = ("wordpress_sec_" if sec else "wordpress_") + COOKIEHASH
        # Same user/expiry/token, different HMAC per scheme — as wp_generate_auth_cookie() does.
        value = "admin%%7C%d%%7C%s%%7C%s" % (exp, token, secrets.token_hex(32))
        li_value = "admin%%7C%d%%7C%s%%7C%s" % (exp, token, secrets.token_hex(32))
        flags = "; secure; HttpOnly" if sec else "; HttpOnly"
        return [
            ("Set-Cookie", "%s=%s; path=%s/wp-content/plugins%s" % (auth_name, value, base, flags)),
            ("Set-Cookie", "%s=%s; path=%s/wp-admin%s" % (auth_name, value, base, flags)),
            ("Set-Cookie", "wordpress_logged_in_%s=%s; path=%s/; HttpOnly" % (COOKIEHASH, li_value, base)),
        ]

    def do_GET(self):
        url = urlsplit(self.path)
        qs = parse_qs(url.query)

        base = _base_of(url.path, "/wp-admin/profile.php")
        if base is not None:
            token = self._session()
            if token is None:
                self._send(302, "", headers=[("Location", "%s/wp-login.php?redirect_to=%%2Fwp-admin%%2Fprofile.php&reauth=1" % base)])
                return
            nonce = SESSIONS[token]
            self._send(200, (
                "<!DOCTYPE html><html><head><title>Profile &lsaquo; WordPress</title></head>"
                "<body class=\"wp-admin profile-php\"><div id=\"wpadminbar\" class=\"nojq\">"
                "<a class=\"ab-item\" href=\"%s/wp-login.php?action=logout&#038;_wpnonce=%s\">Log Out</a></div>"
                "<form id=\"your-profile\" action=\"%s/wp-admin/profile.php\" method=\"post\">"
                "<input type=\"text\" name=\"user_login\" id=\"user_login\" value=\"admin\" disabled=\"disabled\" class=\"regular-text\" />"
                "</form></body></html>") % (base, nonce, base))
            return

        base = _base_of(url.path, "/wp-login.php")
        if base is not None:
            if qs.get("action") == ["logout"]:
                token = self._session()
                if token and qs.get("_wpnonce") == [SESSIONS[token]]:
                    del SESSIONS[token]
                    self._send(302, "", headers=[("Location", "%s/wp-login.php?loggedout=true" % base)])
                    return
                self._send(403, "<p>Do you really want to log out?</p>")
                return
            self._send(200, "<html><body class=\"login\"><form name=\"loginform\" id=\"loginform\"></form></body></html>")
            return

        if url.path in ("/", "/wordpress/", "/blog/"):
            base = url.path.rstrip("/")
            headers = []
            if VULN_MODE and qs.get("up_auto_log") == ["true"]:
                headers = self._login_cookies(base)
            self._send(200, "<!DOCTYPE html><html><head><meta name=\"generator\" content=\"WordPress 4.9\" /></head>"
                            "<body class=\"home blog\">Just another WordPress site</body></html>", headers=headers)
            return

        self._send(404, "<html><body>Page not found</body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
