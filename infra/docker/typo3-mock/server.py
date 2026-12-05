#!/usr/bin/env python3
"""TYPO3 4.x backend login mock (/typo3/index.php).

Reproduces the failed-login delay of typo3/index.php, SC_index::checkRedirect():

  vuln    (TYPO3 < 4.3.12 / 4.4.9 / 4.5.4, CVE-2011-4628)
          } elseif (!$BE_USER->user['uid'] && $this->commandLI) {
              sleep(5);   // Wrong password, wait for 5 seconds
          -> a failed login that omits the commandLI submit-button field is
             answered at once: the brute-force delay is bypassed.
  patched (fixed releases)
          } elseif (!$BE_USER->user['uid'] && $this->isLoginInProgress()) {
          isLoginInProgress() = !(empty(username) && empty(commandLI))
          -> every failed login with a username waits 5 s.

TYPO3_MODE (env):
  vuln     4.5.3 behaviour
  patched  4.5.4 behaviour
  tarpit   no TYPO3 delay at all, but every login POST is slowed by the same
           6 s (WAF / reverse-proxy rate limiting): must stay clean
  nodelay  a login page that never delays a failed login: must stay clean
"""
import os
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

from mocklib import serve

MODE = os.environ.get("TYPO3_MODE", "patched")

LOGIN_PAGE = """<?xml version="1.0" encoding="utf-8"?>
<!DOCTYPE html PUBLIC "-//W3C//DTD XHTML 1.0 Transitional//EN" "http://www.w3.org/TR/xhtml1/DTD/xhtml1-transitional.dtd">
<html xmlns="http://www.w3.org/1999/xhtml" xml:lang="en" lang="en">
<head>
<!-- TYPO3 Script ID: typo3/index.php -->
<meta http-equiv="Content-Type" content="text/html; charset=utf-8" />
<meta name="generator" content="TYPO3 4.5 CMS, http://typo3.com, &#169; Kasper Sk&#229;rh&#248;j 1998-2010, extensions are copyright of their respective owners." />
<title>TYPO3 Login: New TYPO3 site</title>
</head>
<body onload="startUp();">
<form action="index.php" method="post" name="loginform" onsubmit="doChallengeResponse(1);">
<input type="hidden" name="login_status" value="login" />
<div id="t3-login-form-fields"{error}>
<input type="text" id="t3-username" name="username" value="" class="t3-username" tabindex="1" />
<input type="password" id="t3-password" name="p_field" value="" class="t3-password" tabindex="2" />
<input type="submit" name="commandLI" id="t3-login-submit" value="Login" class="t3-login-submit" tabindex="4" />
</div>
<input type="hidden" name="userident" value="" />
<input type="hidden" name="challenge" value="{challenge}" />
<input type="hidden" name="redirect_url" value="backend.php" />
<input type="hidden" name="loginRefresh" value="" />
<input type="hidden" name="interface" value="backend" />
</form>
</body>
</html>
"""


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"

    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Expires", "0")
        self.send_header("Last-Modified", time.strftime("%a, %d %b %Y %H:%M:%S GMT", time.gmtime()))
        self.send_header("Cache-Control", "no-cache, must-revalidate")
        self.send_header("Pragma", "no-cache")
        self.send_header("Set-Cookie", "be_typo_user=6f1c0e2b3a9d4c5e8f7a6b5c4d3e2f1a; path=/")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _page(self, error=False):
        return LOGIN_PAGE.format(
            error=' class="error"' if error else "",
            challenge="5b1e1e8e2bb1c3a3c0d4c0bd9c0f8e21",
        )

    def _route(self):
        return self.path.split("?", 1)[0]

    def do_GET(self):
        if self._route() in ("/typo3/index.php", "/typo3/"):
            self._send(200, self._page())
        else:
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length).decode("utf-8", "replace") if length else ""
        if self._route() not in ("/typo3/index.php", "/typo3/"):
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")
            return
        form = parse_qs(raw, keep_blank_values=True)
        get = lambda k: (form.get(k) or [""])[0]
        login = get("login_status") == "login"
        username, command_li = get("username"), get("commandLI")
        # t3lib_userauth::checkAuthentication(): a login with uname + uident is
        # aborted when the Referer host differs from the request host
        # (TYPO3_CONF_VARS[SYS][doNotCheckReferer] = 0 by default).
        host = (self.headers.get("Host") or "").rsplit(":", 1)[0]
        ref_host = urlparse(self.headers.get("Referer") or "").hostname or ""
        if login and username and get("userident") and ref_host != host:
            self._send(500, 'TYPO3 Fatal Error: Error: This host address ("%s") and the referer host ("%s") mismatches!' % (host, ref_host))
            return
        # No account ever authenticates here: every login attempt fails.
        if login:
            if MODE == "vuln" and command_li:
                time.sleep(5)
            elif MODE == "patched" and (username or command_li):
                time.sleep(5)
            elif MODE == "tarpit":
                time.sleep(6)
        error = bool(command_li) if MODE == "vuln" else bool(username or command_li)
        self._send(200, self._page(error=login and error))


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
