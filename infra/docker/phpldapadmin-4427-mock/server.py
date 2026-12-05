#!/usr/bin/env python3
# Mock for phpLDAPadmin 1.1.0.x cmd.php directory traversal / local file
# inclusion (CVE-2009-4427).
#
# The real 1.1.0.5 htdocs/cmd.php does
#     $www['cmd'] = get_request('cmd','REQUEST');
#     ...
#     elseif (defined('HTDOCDIR') && file_exists(HTDOCDIR.$www['cmd'].'.php'))
#         $file = HTDOCDIR.$www['cmd'].'.php';
#     elseif (file_exists('welcome.php'))
#         $file = 'welcome.php';
#     ...
#     if ($file) include $file;
# and prints the included output inside the page body
# (<div id="main_page"><table class="body">...<tr><td>OUTPUT</td></tr>).
# On PHP < 5.3.4 a NUL byte (%00) in cmd cuts the ".php" suffix off, so
# cmd=../../../../../../../../../etc/passwd%00 includes /etc/passwd
# (lib/common.php even strips magic_quotes_gpc's "\0" escaping back to NUL).
# index.php ends with include './cmd.php', so index.php?cmd=... works in a
# single request; cmd.php itself needs the PLASESSID session that index.php
# created (else it redirects to index.php).
#
# PLA_MODE
#   vuln     : 1.1.0.5 on PHP < 5.3.4 — cmd up to the NUL is included, through
#              index.php and through cmd.php.
#   cmd-only : same, but only cmd.php honours cmd (index.php always shows the
#              welcome page); cmd.php needs the PLASESSID cookie issued by
#              index.php, and a load-balancer cookie is set AFTER PLASESSID —
#              exercises the feed's session fallback (the source check's path).
#   newphp   : 1.1.0.5 on PHP >= 5.3.4 — paths with a NUL byte never exist,
#              the welcome page comes back.
#   patched  : 1.2.x — an unknown command is refused with a redirect to
#              index.php?redirect=true.
#   blanket  : a tarpit printing the phpLDAPadmin page + /etc/passwd for every
#              cmd — the feed's absent-file control must keep it unreported.
# PLA_OS
#   linux (default) | windows (win.ini) | windows-bootini (boot.ini only)
# PLA_DIR
#   install path, default "/phpldapadmin"; every other path answers 404.
import os
import posixpath
import secrets
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("PLA_MODE", "patched")
OS = os.environ.get("PLA_OS", "linux")
DIR = os.environ.get("PLA_DIR", "/phpldapadmin")
HTDOCDIR = "/usr/share/phpldapadmin/htdocs/" if OS == "linux" else "/xampp/phpldapadmin/htdocs/"

# Benign canned system files (no real secret; root's field is the shadow "x").
PASSWD = (
    "root:x:0:0:root:/root:/bin/bash\n"
    "daemon:x:1:1:daemon:/usr/sbin:/bin/sh\n"
    "www-data:x:33:33:www-data:/var/www:/bin/sh\n"
    "openldap:x:104:108:OpenLDAP Server Account,,,:/var/lib/ldap:/bin/false\n"
)
WININI = "; for 16-bit app support\r\n[fonts]\r\n[extensions]\r\n[mci extensions]\r\n[files]\r\n[Mail]\r\nMAPI=1\r\n"
BOOTINI = (
    "[boot loader]\r\ntimeout=30\r\ndefault=multi(0)disk(0)rdisk(0)partition(1)\\WINDOWS\r\n"
    "[operating systems]\r\nmulti(0)disk(0)rdisk(0)partition(1)\\WINDOWS=\"Microsoft Windows XP Professional\" /fastdetect\r\n"
)
if OS == "linux":
    FILES = {"/etc/passwd": PASSWD}
elif OS == "windows":
    FILES = {"/windows/win.ini": WININI, "/boot.ini": BOOTINI}
else:  # windows-bootini: Windows 2000 / XP-era layout without windows/win.ini
    FILES = {"/boot.ini": BOOTINI}

WELCOME = (
    "<center>\n<br />\n<br />\n"
    '<img src="images/logo.png" title="phpLDAPadmin logo" alt="phpLDAPadmin logo" /><br />\n'
    "<br />\nUse the menu to the left to navigate\n<br />\n<br />\n"
    '<a href="cmd.php?cmd=show_credits">Credits</a> |\n'
    '<a href="cmd.php?cmd=show_changelog">ChangeLog</a>\n'
    "</center>\n"
)

SESSIONS = set()


def page(body):
    # lib/page.php display() of 1.1.0.5 (tree and control panel trimmed).
    return (
        '<?xml version="1.0" encoding="utf-8"?>\n'
        '<!DOCTYPE html PUBLIC "-//W3C//DTD XHTML Basic 1.0//EN"\n'
        '"http://www.w3.org/TR/xhtml-basic/xhtml-basic10.dtd">\n\n'
        '<html xmlns="http://www.w3.org/1999/xhtml" xml:lang="auto" lang="auto" dir="ltr">\n\n'
        "<head><title>phpLDAPadmin (1.1.0.5) - </title>"
        '<link type="text/css" rel="stylesheet" href="css/style.css" />'
        '<link rel="shortcut icon" href="images//favicon.ico" type="image/vnd.microsoft.icon" />'
        "</head>\n"
        '<body>\n<table class="page" border=0 width=100%><tr class="head"><td colspan=0>phpLDAPadmin </td></tr>\n'
        '<tr class="control"><td colspan=3><table class="control" border=0><tr>'
        '<td><a href="cmd.php?cmd=welcome" title="Home"><img src="images/home-big.png" alt="Home" /><br />Home</a></td>'
        "</tr></table></td></tr>\n"
        '<tr><td class="tree" colspan=2><a href="cmd.php?cmd=login_form">login</a></td>\n'
        '<td class="body" width=80%><div id="main_page">\n'
        '<table class="body"><tr><td class="head"></td></tr><tr><td>' + body + "</td></tr></table>"
        "</div></td></tr>\n"
        '<tr class="foot"><td colspan=3>1.1.0.5</td></tr></table></body></html>'
    )


def include(cmd):
    """Output of cmd.php's file selection + include for this mode."""
    if MODE == "blanket":
        return PASSWD
    if MODE in ("vuln", "cmd-only") and "\x00" in cmd:
        # PHP < 5.3.4: the C-level stat()/open() stop at the NUL byte.
        p = posixpath.normpath(HTDOCDIR + cmd.split("\x00", 1)[0])
        content = FILES.get(p.lower() if OS != "linux" else p)
        if content is not None:
            return content
    return WELCOME


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, headers=()):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", 'text/html; charset="UTF-8"')
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _session(self):
        """(valid_session, extra Set-Cookie headers) like pla_session_start()."""
        for part in self.headers.get("Cookie", "").split(";"):
            k, _, v = part.strip().partition("=")
            if k == "PLASESSID" and v in SESSIONS:
                return True, []
        sid = secrets.token_hex(16)
        SESSIONS.add(sid)
        hdrs = [("Set-Cookie", "PLASESSID=%s; path=/" % sid), ("Cache-control", "private")]
        if MODE == "cmd-only":
            hdrs.append(("Set-Cookie", "LBROUTE=node1; path=/"))
        return False, hdrs

    def do_GET(self):
        parts = urlsplit(self.path)
        script = parts.path[len(DIR):] if parts.path.startswith(DIR + "/") else None
        if script in ("/", ""):
            script = "/index.php"
        if script not in ("/index.php", "/cmd.php"):
            self._send(404, "<html><body><h1>404 Not Found</h1></body></html>")
            return
        cmd = ""
        for k, v in parse_qsl(parts.query, keep_blank_values=True):
            if k == "cmd":
                cmd = v
        valid, hdrs = self._session()
        if script == "/cmd.php" and not valid:
            # No plaConfig in a brand-new session: back to index.php.
            self._send(302, "", hdrs + [("Location", "index.php")])
            return
        if MODE == "patched" and cmd and cmd not in ("welcome", "login_form"):
            # 1.2.x: isCommandAvailable('script', cmd) is false.
            self._send(302, "", hdrs + [("Location", "index.php?redirect=true")])
            return
        if MODE == "cmd-only" and script == "/index.php":
            cmd = ""
        self._send(200, page(include(cmd) if cmd else WELCOME), hdrs)

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        self.rfile.read(length)
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
