#!/usr/bin/env python3
"""Ortro mock (CVE-2009-4519).

Reproduces what the real Ortro web UI (ortro-core 1.3.3 / 1.3.4, www/index.php)
serves, read from the upstream source:

- GET <dir>/index.php without a session -> login page. Its footer
  (www/template/footer.php) prints `Powered by <a ...>Ortro</a> - v<ORTRO_VERSION>`
  and the header shows `img/ortro-logo.png`.
- POST <dir>/index.php with username/password -> PEAR Auth login, then
  `header('location:?mode=view')` (302) whether or not it succeeded; the session
  cookie (PHPSESSID) comes from session_start() on that same request.
- GET <dir>/index.php?cat=filemanager&id_system=..&download=<file> with a logged-in
  session -> httpDownload() of ORTRO_INCOMING/<id_system>//<file> as
  application/force-download. 1.3.3 (vuln) does not filter `download`, so `../`
  walks out of the data directory and the real file is read. 1.3.4 (patched) only
  downloads when `is_file($f) && strpos($f, '..') === false`, otherwise falls
  through to the normal (logged-in) page.

ORTRO_VERSION overrides the advertised version (e.g. 1.3.2a, 1.2.0rc2, 1.3.5);
ORTRO_DIR mounts the app under a sub-directory (e.g. /ortro) instead of /;
ORTRO_PASSWORD sets the password of user `ortro`; ORTRO_INCOMING moves the data dir.
"""
import os
import posixpath
import secrets
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN_MODE = os.environ.get("ORTRO_MODE", "patched") == "vuln"
VERSION = os.environ.get("ORTRO_VERSION") or ("1.3.3" if VULN_MODE else "1.3.4")
APP_DIR = os.environ.get("ORTRO_DIR", "").rstrip("/")
USERS = {"ortro": os.environ.get("ORTRO_PASSWORD", "ortro-test-pw")}
INCOMING = os.environ.get("ORTRO_INCOMING", "/opt/ortro/data/incoming/")
SESSIONS = {}

FOOTER = (
    '<div class="footer">Powered by <a href="http://www.ortro.net/" target="_blank">'
    'Ortro</a> - v%s - <a href="http://dev.ortro.net/" target="_blank">'
    'Bug/feature request</a></div>' % VERSION
)
LOGIN_PAGE = (
    '<!DOCTYPE html PUBLIC "-//W3C//DTD XHTML 1.0 Transitional//EN">\n'
    "<html><head><title>Ortro</title>"
    '<link rel="stylesheet" type="text/css" href="css/layout_login.css"/></head>'
    '<body onload="document.logon.username.focus();">'
    '<div class="header-login"><img src="img/ortro-logo.png" border="0" alt="ortro"/></div>'
    '<center><form name="logon" id="logon" method="post" action="index.php">'
    '<input name="username" type="text" /> Username<br/>'
    '<input name="password" type="password" /> Password<br/>'
    '<input name="btnSubmit" value="Login" type="submit" /></form></center>'
    + FOOTER + "</body></html>"
)
HOME_PAGE = (
    "<html><head><title>Ortro</title></head><body>"
    '<div class="header"><img src="img/ortro-logo.png" border="0" alt="ortro"/></div>'
    "<table><tr><td>menu</td><td class=\"content\">Systems / Jobs</td></tr></table>"
    + FOOTER + "</body></html>"
)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html", headers=None, extra_cookie=None):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        if extra_cookie:
            self.send_header("Set-Cookie", extra_cookie)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _session(self):
        """Return (sid, is_new) like PHP session_start()."""
        for part in self.headers.get("Cookie", "").split(";"):
            k, _, v = part.strip().partition("=")
            if k == "PHPSESSID" and v in SESSIONS:
                return v, False
        sid = secrets.token_hex(13)
        SESSIONS[sid] = {}
        return sid, True

    def _handle(self, params):
        url = urlsplit(self.path)
        if url.path not in (APP_DIR + "/index.php", APP_DIR + "/"):
            self._send(404, "<html><body>404 Not Found</body></html>")
            return
        q = {k: v[0] for k, v in parse_qs(url.query, keep_blank_values=True).items()}
        q.update(params)
        sid, new = self._session()
        hdrs = {"Set-Cookie": "PHPSESSID=%s; path=/" % sid} if new else {}
        sess = SESSIONS[sid]

        if not sess.get("username"):
            if "username" in q and "password" in q:
                regen = None
                if USERS.get(q["username"]) == q["password"]:
                    # PEAR Auth: session_regenerate_id(true) on login, so PHP 5 sends a
                    # second Set-Cookie with the new id (the old session is destroyed).
                    del SESSIONS[sid]
                    sid = secrets.token_hex(13)
                    SESSIONS[sid] = sess = {"username": q["username"]}
                    regen = "PHPSESSID=%s; path=/" % sid
                hdrs["Location"] = "?mode=view" if sess.get("username") else "?"
                self._send(302, "", headers=hdrs, extra_cookie=regen)
            else:
                self._send(200, LOGIN_PAGE, headers=hdrs)
            return

        if q.get("download"):
            base = INCOMING if q.get("cat") == "filemanager" else "/opt/ortro/data/reports/"
            f = base + q.get("id_system", "") + "/" + q.get("download")
            resolved = posixpath.normpath(f)
            allowed = VULN_MODE or (".." not in f and os.path.isfile(resolved))
            if allowed:
                try:
                    with open(resolved, "rb") as fh:
                        data = fh.read()
                except OSError:
                    data = b""
                hdrs["Content-Disposition"] = 'attachment; filename="%s";' % q["download"]
                self._send(200, data, ct="application/force-download", headers=hdrs)
                return
        self._send(200, HOME_PAGE, headers=hdrs)

    def do_GET(self):
        self._handle({})

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(n).decode("utf-8", "replace")
        params = {k: v[0] for k, v in parse_qs(body, keep_blank_values=True).items()}
        self._handle(params)


if __name__ == "__main__":
    os.makedirs(INCOMING, exist_ok=True)
    serve(Handler, HTTPServer)
