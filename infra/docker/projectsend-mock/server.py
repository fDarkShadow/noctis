#!/usr/bin/env python3
"""ProjectSend mock for CVE-2024-11680 (options.php without log_in_required()).

Modelled on the upstream tags r1295/r1415/r1605 (vulnerable) and r1720 (fixed) of
github.com/ignacionelson/ProjectSend:
- index.php starts a PHP session, renders the login form with the session csrf_token and
  any pending flash message (then clears it).
- every POST is rejected with 403 unless csrf_token matches the session token (csrf.php).
- options.php (vuln): no login check; with a non-empty POST it skips save when any posted
  field is empty, stores the error flash, then redirects to options.php?section=<posted
  section>. Any field that IS saved changes the mock's options (the login page title
  shows this_install_title), so a probe that writes is visible.
- options.php (patched): log_in_required() — session destroyed, 303 to index.php.

PROJECTSEND_FLAVOR selects the vulnerable variant:
  php7 (default) — r1584+ on PHP 7: flash + 303 options.php?section=
  php8           — r1584+ on PHP 8: flash set, then the action-log call fatals → empty 500
  old            — r1295..r1415 on PHP 7 + non-strict sql_mode: no flash, 302
                   options.php?section=&status=3
  old_strict     — r1295..r1415 on PHP 8 or a strict MySQL/MariaDB: no flash, the
                   action-log insert fails → empty 500
(php7 also assumes a non-strict sql_mode; on a strict one it behaves like php8.)
PROJECTSEND_LB_COOKIE=1 adds a load-balancer cookie after PHPSESSID.
"""
import html, os, secrets, urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN_MODE = os.environ.get("PROJECTSEND_MODE", "patched") == "vuln"
FLAVOR = os.environ.get("PROJECTSEND_FLAVOR", "php7")
LB_COOKIE = os.environ.get("PROJECTSEND_LB_COOKIE") == "1"

SESSIONS = {}  # sid -> {"csrf": token, "flash": [..]}
OPTIONS = {"this_install_title": "Acme File Share"}
MISSING = "Some fields were not completed. Options could not be saved."


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _session(self):
        cookies = {}
        for part in self.headers.get("Cookie", "").split(";"):
            if "=" in part:
                k, v = part.strip().split("=", 1)
                cookies[k] = v
        sid = cookies.get("PHPSESSID")
        if sid in SESSIONS:
            return sid, SESSIONS[sid], False
        sid = secrets.token_hex(13)
        SESSIONS[sid] = {"csrf": None, "flash": []}
        return sid, SESSIONS[sid], True

    def _reply(self, code, body=b"", ct="text/html; charset=UTF-8", headers=()):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _cookies(self, sid, new):
        h = []
        if new:
            h.append(("Set-Cookie", "PHPSESSID=%s; path=/" % sid))
        if LB_COOKIE:
            h.append(("Set-Cookie", "AWSALB=%s; Path=/" % secrets.token_hex(16)))
        return h

    def _login_page(self):
        sid, sess, new = self._session()
        if sess["csrf"] is None:
            sess["csrf"] = secrets.token_hex(32)
        flash = "".join('<div class="alert alert-danger">%s</div>' % m for m in sess["flash"])
        sess["flash"] = []
        title = html.escape(OPTIONS["this_install_title"])
        body = (
            "<!doctype html><html><head><title>Log in &raquo; %s</title></head><body>"
            '<div class="row justify-content-md-center"><div class="col-12">%s</div></div>'
            '<form action="index.php" name="login_admin" role="form" id="login_form" method="post">'
            '<input type="hidden" name="csrf_token" value="%s" />'
            '<input type="hidden" name="do" value="login">'
            '<input type="text" name="username" id="username" value="" class="form-control" autofocus />'
            '<input type="password" name="password" id="password" class="form-control" />'
            "</form><footer>ProjectSend</footer></body></html>" % (title, flash, sess["csrf"])
        )
        self._reply(200, body, headers=self._cookies(sid, new))

    def do_GET(self):
        path = urllib.parse.urlsplit(self.path).path
        if path in ("/", "/index.php"):
            self._login_page()
        elif path == "/options.php":
            sid, sess, new = self._session()
            if VULN_MODE:
                # Anonymous GET renders the page header, which bounces to the login page.
                self._reply(303, headers=[("Location", "http://localhost/index.php")] + self._cookies(sid, new))
            else:
                SESSIONS.pop(sid, None)
                self._reply(303, headers=[("Location", "http://localhost/index.php")])
        else:
            self._reply(404, "<html><body>Not found</body></html>")

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        raw = self.rfile.read(length).decode("utf-8", errors="replace")
        form = urllib.parse.parse_qs(raw, keep_blank_values=True)
        post = {k: v[-1] for k, v in form.items()}
        split = urllib.parse.urlsplit(self.path)
        query = {k: v[-1] for k, v in urllib.parse.parse_qs(split.query).items()}
        sid, sess, new = self._session()

        # includes/security/csrf.php — every POST.
        if not sess["csrf"] or post.get("csrf_token") != sess["csrf"]:
            self._reply(403, "<html><body>403 Forbidden</body></html>")
            return

        if split.path != "/options.php":
            self._reply(404, "<html><body>Not found</body></html>")
            return

        if not VULN_MODE:  # r1720: log_in_required()
            SESSIONS.pop(sid, None)
            self._reply(303, headers=[("Location", "http://localhost/index.php")])
            return

        section = query.get("section") or post.get("section") or ""
        if section not in ("general", "clients", "privacy", "email", "security",
                           "branding", "external_login", "cron"):
            self._reply(303, headers=[("Location", "http://localhost/options.php?section=general")])
            return
        post.pop("csrf_token", None)
        missing = any(v == "" for v in post.values())
        if missing:
            if FLAVOR not in ("old", "old_strict"):
                sess["flash"].append(MISSING)
        else:
            OPTIONS.update(post)  # a probe that writes changes the site
        if FLAVOR in ("php8", "old_strict"):
            self._reply(500)  # undefined CURRENT_USER_ID in the action log call
            return
        loc = "http://localhost/options.php?section=" + html.escape(post.get("section", ""))
        if FLAVOR == "old":
            loc += "&status=3" if missing else "&status=1"
            self._reply(302, headers=[("Location", loc)])
        else:
            self._reply(303, headers=[("Location", loc)])


if __name__ == "__main__":
    serve(Handler, HTTPServer)
