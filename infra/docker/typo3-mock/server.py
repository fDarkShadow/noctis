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

TYPO3_PHPCHECK (env, independent of TYPO3_MODE) — misc/phpcheck/index.php
debug script (CVE-2005-4875), served under TYPO3_PHPCHECK_DIR (default ""):
  none     (default) no such script: 404
  open     TYPO3 <= 3.8.0 incfile.php: on any GET parameter, the getIndpEnv()
           table (QUERY_STRING echoed) followed by phpinfo()
  guarded  TYPO3 4.x incfile.php: die() for clients outside 192.168/127.0.0.1
           (the scanner is treated as such a client)
  static   a saved copy of an "open" page (the query string is not echoed):
           must stay clean

TYPO3_LFI (env, independent of the others) — sysext/workspaces/Classes/Controller/
AbstractController.php, served under TYPO3_LFI_DIR (default "") + "/typo3/sysext/...".
Its `require_once($GLOBALS['BACK_PATH'] . 'template.php')` (CVE-2011-4614):
  none      (default) no such script: 404
  vuln      TYPO3 4.5.x < 4.5.9 / 4.6.x < 4.6.2: BACK_PATH from the request, a NUL
            byte (PHP < 5.3.4) cuts the suffix off -> any readable file is output
  patched   fixed releases: the path is built from PATH_site, nothing is included
  blanket   a tarpit that prints /etc/passwd on every request (must stay clean)
  honeypot  fake /etc/passwd for any BACK_PATH ENDING in etc/passwd (must stay clean)
TYPO3_VERSION (env, independent of the others) — the backend login page of TYPO3 4.0-4.2 prints
the copyright notice "TYPO3 CMS ver. <version>" (t3lib_BEfunc::TYPO3_copyRightNotice()), served
under TYPO3_VERSION_DIR (default "") + "/typo3/index.php". Unset (default): the notice is absent.
  4.2.0  an affected release (CVE-2008-2717 / CVE-2008-2718); 4.2.1 / 4.1.7 / 4.0.9: fixed
TYPO3_VERSION_NOTICE=generator-only prints only the <meta generator> "TYPO3 4.2 CMS" (no exact
version: must stay clean).
TYPO3_SELECTIMG (env, independent of the others) — typo3/sysext/rtehtmlarea/mod4/select_image.php
(TYPO3 <= 6.1.7): needs a backend session; the admin login described under TYPO3_REDIRECT is also accepted
when this is set. RTEtsConfigParams is printed in the page
  none     (default) no such script: 404
  vuln     the parameter is written unescaped
  patched  the parameter is HTML-escaped
  echo     any script under mod4/ reflects the parameter unescaped, with or without a session
TYPO3_REDIRECT (env, independent of the others) — typo3/tce_file.php?redirect=<url> (CVE-2010-3661),
served under "/typo3/tce_file.php". Needs a backend session: a backend login (POST /typo3/index.php,
login_status=login, username=admin, userident=<TYPO3_ADMIN_PASSWORD>) answers 302 with the
be_typo_user session cookie; without that cookie tce_file.php sends the visitor to the login page.
  none     (default) no such script: 404
  vuln     TYPO3 <= 4.4.0 (4.1.13, 4.2.12, 4.3.3): a logged-in request is answered 302 with
           Location = the redirect parameter, whatever the host
  patched  fixed releases: only a local redirect URL is followed, an external one goes to
           the backend start page
  blanket  redirects to the parameter for every request, session or not (must stay clean)
TYPO3_JUMPURL (env, independent of the others) — the front end's jumpUrl handler
(tslib_fe::jumpurl, CVE-2009-0815), served under TYPO3_JUMPURL_DIR (default "") + "/" and "/index.php".
GET ?jumpurl=<file>&juSecure=1&locationData=<x> with a wrong/absent juHash:
  none     (default) no such handler: 404
  vuln     TYPO3 < 4.2.6: the error message prints the calculated juHash; a request carrying it reads
           the file (only typo3conf/localconf.php exists, a missing one is "not a valid file")
  patched  fixed releases: the error message no longer carries the hash
  blanket  leaks the juHash like vuln, but prints localconf.php for every request carrying a juHash,
           even for an absent file (must stay clean: the control catches it)
TYPO3_FELOGIN (env, independent of the others) — the front-end login box logout redirect
(CVE-2010-3669, TYPO3-SA-2010-012), GET /typo3/?L=OUT&redirect_url=<url>:
  none     (default) no such handling: the plain login page
  vuln     TYPO3 < 4.2.13 / 4.3.4 / 4.4.1: 302 with Location = redirect_url, whatever the host
  patched  fixed releases: an external redirect_url is ignored (login page, 200)
  blanket  redirects to redirect_url for every request carrying it, with or without L=OUT
           (must stay clean: the control request catches it)
TYPO3_LFI_OS: linux (default) | windows (only windows/win.ini) | windows-bootini (only boot.ini)
"""
import hashlib
import html
import os
import posixpath
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, parse_qsl, unquote, urlparse, urlsplit

from mocklib import serve

MODE = os.environ.get("TYPO3_MODE", "patched")
PHPCHECK = os.environ.get("TYPO3_PHPCHECK", "none")
PHPCHECK_PATH = os.environ.get("TYPO3_PHPCHECK_DIR", "") + "/misc/phpcheck/index.php"

VERSION = os.environ.get("TYPO3_VERSION", "")
VERSION_DIR = os.environ.get("TYPO3_VERSION_DIR", "")
VERSION_NOTICE = os.environ.get("TYPO3_VERSION_NOTICE", "full")

LFI = os.environ.get("TYPO3_LFI", "none")
LFI_OS = os.environ.get("TYPO3_LFI_OS", "linux")
LFI_DIR = os.environ.get("TYPO3_LFI_DIR", "")
LFI_PATH = LFI_DIR + "/typo3/sysext/workspaces/Classes/Controller/AbstractController.php"
LFI_SCRIPT_DIR = ("c:/inetpub/wwwroot" if LFI_OS.startswith("windows") else "/var/www/html") \
    + LFI_DIR + "/typo3/sysext/workspaces/Classes/Controller"
# Benign canned system files (no real secret; root's field is the shadow "x").
LFI_PASSWD = ("root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/bin/sh\n"
              "www-data:x:33:33:www-data:/var/www:/bin/sh\nnobody:x:65534:65534:nobody:/nonexistent:/bin/sh\n")
LFI_WIN_INI = "; for 16-bit app support\r\n[fonts]\r\n[extensions]\r\n[mci extensions]\r\n[files]\r\n"
LFI_BOOT_INI = "[boot loader]\r\ntimeout=30\r\ndefault=multi(0)disk(0)rdisk(0)partition(1)\\WINDOWS\r\n"
JUMPURL = os.environ.get("TYPO3_JUMPURL", "none")
JUMPURL_DIR = os.environ.get("TYPO3_JUMPURL_DIR", "")
JUMPURL_KEY = "noctis-mock-encryption-key"
# Benign canned typo3conf/localconf.php (no real secret).
LOCALCONF = ("<?php\n$TYPO3_CONF_VARS['SYS']['sitename'] = 'New TYPO3 site';\n"
             "$typo_db_extTableDef_script = 'extTables.php';\n$typo_db_username = 'typo3user';\n"
             "$typo_db_password = 'noctis-mock-not-a-secret';\n$typo_db_host = 'localhost';\n"
             "$typo_db = 'typo3db';\n?>\n")
REDIRECT = os.environ.get("TYPO3_REDIRECT", "none")
REDIRECT_PATH = "/typo3/tce_file.php"
FELOGIN = os.environ.get("TYPO3_FELOGIN", "none")
SELIMG = os.environ.get("TYPO3_SELECTIMG", "none")
SELIMG_PATH = "/typo3/sysext/rtehtmlarea/mod4/select_image.php"
ADMIN_USER = "admin"
ADMIN_PASSWORD = os.environ.get("TYPO3_ADMIN_PASSWORD", "t3-admin-pw")
ADMIN_SESSION = "be_typo_user=a7c3d1e5f9b2486c0d3e7f1a5b9c2d4e"
LFI_FILES = {"windows": {"c:/windows/win.ini": LFI_WIN_INI},
             "windows-bootini": {"c:/boot.ini": LFI_BOOT_INI}}.get(LFI_OS, {"/etc/passwd": LFI_PASSWD})


def lfi_lookup(back_path):
    """require_once($BACK_PATH . 'template.php'): a NUL byte truncates the suffix."""
    if "\x00" in back_path:
        back_path = back_path.split("\x00", 1)[0]
    else:
        back_path += "template.php"
    p = back_path.replace("\\", "/")
    if LFI_OS.startswith("windows"):
        low = p.lower()
        if low.startswith("c:"):
            full = low[2:]
        elif low.startswith("/"):
            full = low
        else:
            full = LFI_SCRIPT_DIR[2:].lower() + "/" + low
        return LFI_FILES.get("c:" + posixpath.normpath("/" + full.lstrip("/")))
    if not p.startswith("/"):
        p = LFI_SCRIPT_DIR + "/" + p
    return LFI_FILES.get(posixpath.normpath("/" + p.lstrip("/")))


PHPCHECK_DIE = ("In the source distribution of TYPO3, this script is disabled by a die() function call."
                "<br/><b>Fix:</b> Open the file misc/phpcheck/incfile.php and remove/out-comment the line "
                "that outputs this message!")

PHPINFO = """<!DOCTYPE html PUBLIC "-//W3C//DTD XHTML 1.0 Transitional//EN" "DTD/xhtml1-transitional.dtd">
<html><head>
<style type="text/css">
body {background-color: #ffffff; color: #000000;}
</style>
<title>phpinfo()</title></head>
<body><div class="center">
<table border="0" cellpadding="3" width="600">
<tr class="h"><td>
<h1 class="p">PHP Version 4.4.0</h1>
</td></tr>
</table><br />
<table border="0" cellpadding="3" width="600">
<tr><td class="e">System </td><td class="v">Linux web1 2.6.12 #1 SMP i686 </td></tr>
<tr><td class="e">Server API </td><td class="v">Apache 2.0 Handler </td></tr>
</table><br />
<h2>PHP Variables</h2>
<table border="0" cellpadding="3" width="600">
<tr><td class="e">_SERVER["SCRIPT_FILENAME"]</td><td class="v">{sfn}</td></tr>
<tr><td class="e">_SERVER["QUERY_STRING"]</td><td class="v">{qs}</td></tr>
</table><br />
</div></body></html>"""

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

    def _redirect(self, location, cookie=None):
        self.send_response(302)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Expires", "0")
        self.send_header("Cache-Control", "no-cache, must-revalidate")
        self.send_header("Pragma", "no-cache")
        if cookie:
            self.send_header("Set-Cookie", cookie + "; path=/; HttpOnly")
        self.send_header("Location", location)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def _tce_file(self):
        """typo3/tce_file.php: the redirect parameter is sent back as Location (CVE-2010-3661)."""
        target = ""
        for k, v in parse_qsl(urlsplit(self.path).query, keep_blank_values=True):
            if k == "redirect":
                target = v
        cookies = self.headers.get("Cookie") or ""
        logged_in = ADMIN_SESSION in cookies
        if REDIRECT == "blanket":
            self._redirect(target)
        elif not logged_in:
            self._redirect("index.php?redirect_url=tce_file.php")
        elif REDIRECT == "vuln":
            self._redirect(target)
        else:
            local = target.startswith("/") and not target.startswith("//")
            self._redirect(target if local else "backend.php")

    def _select_image(self):
        """rtehtmlarea mod4/select_image.php: RTEtsConfigParams reflected in the page (TYPO3 <= 6.1.7)."""
        q = dict(parse_qsl(urlsplit(self.path).query, keep_blank_values=True))
        val = q.get("RTEtsConfigParams", "")
        logged_in = ADMIN_SESSION in (self.headers.get("Cookie") or "")
        if SELIMG != "echo" and not logged_in:
            self._redirect("../../../index.php?redirect_url=select_image.php")
            return
        shown = val if SELIMG in ("vuln", "echo") else html.escape(val, quote=True)
        self._send(200, "<html><head><title>Select image</title></head><body>"
                        "<form name=\"selector\"><input type=\"hidden\" name=\"RTEtsConfigParams\" "
                        "value=\"\" /></form><div class=\"typo3-selectimage\">%s</div></body></html>" % shown)

    def _felogin(self):
        """/typo3/?L=OUT&redirect_url=<url>: the logout redirect (CVE-2010-3669)."""
        q = dict(parse_qsl(urlsplit(self.path).query, keep_blank_values=True))
        target = q.get("redirect_url", "")
        if target and (FELOGIN == "blanket" or (FELOGIN == "vuln" and q.get("L") == "OUT")):
            self._redirect(target)
        else:
            self._send(200, self._page(notice=False))

    def _page(self, error=False, notice=True):
        page = LOGIN_PAGE
        if VERSION and notice and VERSION_NOTICE == "full":
            page = page.replace("</form>", "</form>\n<div id=\"t3-copyright\"><a href=\"http://typo3.com/\" "
                                "target=\"_blank\"><img src=\"gfx/loginlogo_transp.gif\" alt=\"TYPO3 logo\" />"
                                "TYPO3 CMS ver. " + VERSION + "</a>. Copyright &copy; 1998-2008 Kasper Sk&aring;rh&oslash;j. "
                                "Extensions are copyright of their respective owners.</div>")
        return page.format(
            error=' class="error"' if error else "",
            challenge="5b1e1e8e2bb1c3a3c0d4c0bd9c0f8e21",
        )

    def _route(self):
        return self.path.split("?", 1)[0]

    def _phpcheck(self):
        """misc/phpcheck/index.php -> incfile.php (TYPO3_3-8-0 / TYPO3_4-0-0)."""
        qs = self.path.split("?", 1)[1] if "?" in self.path else ""
        if PHPCHECK == "guarded":
            self._send(200, PHPCHECK_DIE)
            return
        if PHPCHECK == "static":
            qs = "arg1,arg2,arg3&p1=parameter1&p2[key]=value"
        elif not qs and not self.headers.get("Referer"):
            self._send(200, '<a href="index.php?arg1,arg2,arg3&p1=parameter1&p2[key]=value#link1" '
                            'name="link1">Click this link to start the test.</a><BR>')
            return
        host = self.headers.get("Host") or ""
        sfn = "/var/www/html" + PHPCHECK_PATH
        q = html.escape(unquote(qs))
        env = [("HTTP_HOST", host), ("TYPO3_HOST_ONLY", host.split(":")[0]),
               ("TYPO3_PORT", host.split(":")[1] if ":" in host else ""),
               ("QUERY_STRING", q), ("REQUEST_URI", html.escape(PHPCHECK_PATH + "?" + unquote(qs))),
               ("SCRIPT_NAME", PHPCHECK_PATH), ("TYPO3_DOCUMENT_ROOT", "/var/www/html"),
               ("SCRIPT_FILENAME", sfn), ("REMOTE_ADDR", self.client_address[0])]
        rows = "".join('<tr><td><font face="Verdana,Arial" size="1">%s</font></td><td>'
                       '<font face="Verdana,Arial" size="1" color=red>%s<BR></font></td></tr>' % (k, v)
                       for k, v in env)
        body = ("<H3>t3lib_div::getIndpEnv()</H3><p>These are 'system variables' returned from "
                "t3lib_div::getIndpEnv() and should be universal for any server configuration:</p>"
                "<table border=1 cellpadding=1 cellspacing=0 bgcolor=white>" + rows + "</table>"
                "<HR><a name=\"link1\"></a>"
                + PHPINFO.replace("{sfn}", sfn).replace("{qs}", q))
        self._send(200, body)

    def _jumpurl(self):
        """tslib_fe::jumpurl() with juSecure=1: the error message leaks the juHash (CVE-2009-0815)."""
        q = dict(parse_qsl(urlsplit(self.path).query, keep_blank_values=True))
        jumpurl, location, ju_hash = q.get("jumpurl", ""), q.get("locationData", ""), q.get("juHash", "")
        if not jumpurl or q.get("juSecure") != "1":
            self._send(200, "<html><body>Home</body></html>")
            return
        calc = hashlib.md5((jumpurl + "" + location + JUMPURL_KEY).encode()).hexdigest()[:10]
        if JUMPURL == "blanket" and ju_hash:
            self._send(200, LOCALCONF, "text/plain")
        elif ju_hash != calc:
            if JUMPURL in ("vuln", "blanket"):
                self._send(200, "jumpurl Secure: Calculated juHash, %s, did not match submitted juHash, %s" % (calc, ju_hash))
            else:
                self._send(200, "jumpurl Secure: Calculated juHash did not match submitted juHash.")
        elif JUMPURL == "vuln" and jumpurl == "typo3conf/localconf.php":
            self._send(200, LOCALCONF, "text/plain")
        else:
            self._send(200, 'jumpurl Secure: "%s" was not a valid file!' % html.escape(jumpurl))

    def _lfi(self):
        back_path = ""
        for k, v in parse_qsl(urlsplit(self.path).query, keep_blank_values=True):
            if k == "BACK_PATH":
                back_path = v
        if LFI == "blanket":
            self._send(200, LFI_PASSWD)
        elif LFI == "honeypot":
            ends = back_path.split("\x00", 1)[0].replace("\\", "/").endswith("etc/passwd")
            self._send(200, LFI_PASSWD if ends else "")
        elif LFI != "vuln":
            self._send(200, "")  # fixed: PATH_site . TYPO3_mainDir . 'template.php'
        else:
            content = lfi_lookup(back_path)
            if content is None:
                self._send(200, "<br />\n<b>Warning</b>:  require_once(%s) [<a href='function.require-once'>"
                                "function.require-once</a>]: failed to open stream: No such file or directory in "
                                "<b>%s/AbstractController.php</b> on line <b>28</b><br />\n" % (back_path, LFI_SCRIPT_DIR))
            else:
                self._send(200, content)

    def do_GET(self):
        if FELOGIN != "none" and self._route() in ("/typo3/", "/typo3"):
            self._felogin()
        elif REDIRECT != "none" and self._route() == REDIRECT_PATH:
            self._tce_file()
        elif SELIMG != "none" and self._route() == SELIMG_PATH:
            self._select_image()
        elif SELIMG == "echo" and self._route().startswith("/typo3/sysext/rtehtmlarea/mod4/"):
            self._select_image()
        elif JUMPURL != "none" and self._route() in (JUMPURL_DIR + "/", JUMPURL_DIR + "/index.php"):
            self._jumpurl()
        elif LFI != "none" and self._route() == LFI_PATH:
            self._lfi()
        elif PHPCHECK != "none" and self._route() == PHPCHECK_PATH:
            self._phpcheck()
        elif VERSION and self._route() in (VERSION_DIR + "/typo3/index.php", VERSION_DIR + "/typo3/"):
            self._send(200, self._page())
        elif self._route() in ("/typo3/index.php", "/typo3/"):
            self._send(200, self._page(notice=False))  # install elsewhere: no notice here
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
        if ((REDIRECT != "none" or SELIMG != "none") and login and username == ADMIN_USER
                and get("userident") == ADMIN_PASSWORD):
            host = (self.headers.get("Host") or "").rsplit(":", 1)[0]
            if (urlparse(self.headers.get("Referer") or "").hostname or "") == host:
                self._redirect("backend.php", ADMIN_SESSION)
                return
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
