#!/usr/bin/env python3
"""FreePBX mock — ARI /recordings/index.php (CVE-2014-7235) and the admin
API handler /admin/config.php?handler=api (CVE-2014-1903).

vuln:    Login::Auth() of the pre-fix ARI (FreePBX < 2.9.0.9 / 2.11.1.5) —
         unserialize(ari_auth cookie) -> array(blob, md5), md5(blob) == chksum,
         unserialize(Crypt::decrypt(blob, default key)) -> username/password,
         compared with `==` to the admin credentials (a PHP bool true equals any
         non-empty string). A match renders the logged-in admin menu.
patched: the fixed ARI json_decode()s the cookie, so a PHP-serialized cookie is
         ignored and the login form is shown.

/admin/config.php?handler=api (CVE-2014-1903):
vuln:    pre-fix fileRequestHandler(): function_exists($_REQUEST['function']) →
         echo json_encode($function($_REQUEST['args'])) — any PHP function, no auth.
patched: fixed handler: only whitelisted functions for an authenticated user,
         otherwise die_freepbx("../view/not allowed").
FREEPBX_AUTHTYPE=database (default none): like FreePBX's default GUI auth, the
         handler only runs when the same request carries valid username/password
         ($_REQUEST, query or form body); otherwise the login page is shown.
"""
import base64
import hashlib
import html
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
from urllib.parse import parse_qs, unquote_plus

from mocklib import serve

VULN_MODE = os.environ.get("FREEPBX_MODE", "patched") == "vuln"
# honeypot: any page of any path answers 200 and echoes the raw request line (decoded), like a
# generic reflector; it is not FreePBX.
HONEYPOT = os.environ.get("FREEPBX_MODE") == "honeypot"

ARI_CRYPT_PASSWORD = b"z1Mc6KRxA7Nw90dGjY5qLXhtrPgJOfeCaUmHvQT3yW8nDsI2VkEpiS4blFoBuZ"
ARI_ADMIN_USERNAME = "admin"
ARI_ADMIN_PASSWORD = "Xq7pLm2vRt9w"
ROOT = "/recordings/index.php"


def _xor(a, b):
    # PHP string ^ string: truncated to the shorter operand.
    return bytes(x ^ y for x, y in zip(a, b))


def ari_decrypt(enc, salt=ARI_CRYPT_PASSWORD, iv_len=16):
    """Port of htdocs_ari/includes/crypt.php Crypt::decrypt()."""
    try:
        enc = base64.b64decode(enc)
    except Exception:
        return b""
    iv = _xor(salt, enc[:iv_len])[:512]
    out = b""
    i = iv_len
    while i < len(enc):
        block = enc[i:i + 16]
        out += _xor(block, hashlib.md5(iv).digest())
        iv = _xor((block + iv)[:512], salt)
        i += 16
    return re.sub(rb"\x13\x00*$", b"", out)


def php_value(tok):
    """Minimal PHP unserialize() of a scalar token: b:0/1, i:N, s:N:"..."."""
    m = re.fullmatch(r'b:([01])', tok)
    if m:
        return m.group(1) == "1"
    m = re.fullmatch(r'i:(-?\d+)', tok)
    if m:
        return int(m.group(1))
    m = re.fullmatch(r's:(\d+):"(.*)"', tok, re.S)
    if m and len(m.group(2).encode()) == int(m.group(1)):
        return m.group(2)
    return None


def php_loose_eq(a, b):
    """PHP `==` between an unserialized value and a configured string."""
    if isinstance(a, bool):
        return a == (b not in ("", "0"))
    return a is not None and str(a) == b


def vulnerable_auth(cookie):
    m = re.fullmatch(r'a:2:\{i:0;s:(\d+):"([^"]*)";i:1;s:32:"([0-9a-f]{32})";\}', cookie)
    if not m or int(m.group(1)) != len(m.group(2)):
        return False
    blob, chksum = m.group(2), m.group(3)
    if hashlib.md5(blob.encode()).hexdigest() != chksum:
        return False
    inner = ari_decrypt(blob).decode("latin-1")
    m = re.fullmatch(r'a:2:\{s:8:"username";(.+?);s:8:"password";(.+?);\}', inner, re.S)
    if not m:
        return False
    user, pw = php_value(m.group(1)), php_value(m.group(2))
    return bool(user) and php_loose_eq(user, ARI_ADMIN_USERNAME) and php_loose_eq(pw, ARI_ADMIN_PASSWORD)


def patched_auth(cookie):
    # Fixed ARI: json_decode() instead of unserialize(). A PHP-serialized cookie
    # is not JSON, so it never yields credentials → the login form is shown.
    return False


def get_cookie(header, name):
    for part in (header or "").split(";"):
        k, _, v = part.strip().partition("=")
        if k == name:
            return unquote_plus(v)  # PHP decodes cookie values like urldecode()
    return None


PAGE = """<!DOCTYPE html PUBLIC "-//W3C//DTD XHTML 1.0 Transitional//EN" "http://www.w3.org/TR/xhtml1/DTD/xhtml1-transitional.dtd">
<html xmlns="http://www.w3.org/1999/xhtml">
  <head>
    <TITLE>User Portal</TITLE>
    <link rel="stylesheet" href="theme/main.css" type="text/css" />
  </head>
  <body>
  <div id="page"><div id="main">
  <div id="nav"><br />{nav}</div>
  <div id="content">{content}</div>
  </div></div>
  </body>
</html>
"""

LOGIN = """<h2>Login</h2><hr>
      <table id='login'>
        <form id='login' name='login' action={root} method='POST'>
          <tr><td class='right'><small><small>Login:&nbsp;&nbsp;</small></small></td>
            <td><input type='text' name='username' value='' maxlength=20 tabindex=1></td></tr>
          <tr><td class='right'><small><small>Password:&nbsp;&nbsp;</small></small></td>
            <td colspan=1><input type='password' name='password' maxlength=20 tabindex=2></td></tr>
          <tr><td></td><td><input type='submit' name='btnSubmit' value='Submit' tabindex=3></td></tr>
          <tr><td class='right'><input type='checkbox' name='remember'></td>
            <td class='left'><p class='small'>Remember Password</p></td></tr>
        </form>
      </table>
      <table id='login_text'><tr><td>Use your <b>Voicemail Mailbox and Password</b><br>This is the same password used for the phone<br><br>For password maintenance or assistance, contact your Phone System Administrator.<br></td></tr></table>"""

NAV = (
    "<small><small><a href='{root}?m=Voicemail&f=display'>Voicemail</a></small></small><br />"
    "<small><small><a href='{root}?m=Callmonitor&f=display'>Call Monitor</a></small></small><br />"
    "<small><small><a href='{root}?m=Settings&f=display'>Settings</a></small></small><br /><br />"
    "<small><small><a href='{root}?logout=1'>Logout</a></small></small>"
)

ADMIN_CONTENT = "<h2>Call Monitor</h2><hr><p>Administrator (admin)</p><table class='callmonitor'><tr><th>Date</th><th>Time</th><th>Caller ID</th></tr></table>"


# A few PHP functions the mock can "call" for the pre-fix API handler. Any other
# name is treated as not existing (function_exists() false → json null).
PHP_FUNCS = {
    "md5": lambda a: hashlib.md5(a.encode()).hexdigest(),
    "sha1": lambda a: hashlib.sha1(a.encode()).hexdigest(),
    "strrev": lambda a: a[::-1],
    "strtoupper": lambda a: a.upper(),
    "strlen": lambda a: len(a.encode()),
}

AUTHTYPE = os.environ.get("FREEPBX_AUTHTYPE", "none")
GUI_ADMIN_USERNAME = "admin"
GUI_ADMIN_PASSWORD = "Pbx&Adm1n 2014"

NOT_ALLOWED = "<h1>FATAL ERROR</h1>\n<h3>../view/not allowed</h3>\n"


GUI_LOGIN = "<form id='loginform' method='post'><input type='text' name='username'><input type='password' name='password'></form>"


def api_handler(query, body=""):
    q = parse_qs(query, keep_blank_values=True)
    for k, v in parse_qs(body, keep_blank_values=True).items():
        q[k] = v   # $_REQUEST: POST overrides GET (request_order "GP")
    if q.get("handler", [""])[0] != "api":
        return None
    if AUTHTYPE == "database":
        if (q.get("username", [""])[0] != GUI_ADMIN_USERNAME
                or q.get("password", [""])[0] != GUI_ADMIN_PASSWORD):
            # gui_auth.php sets $no_auth → handler skipped, login page shown.
            return 200, PAGE.format(nav="", content=GUI_LOGIN), "text/html; charset=utf-8"
    fn = q.get("function", [""])[0]
    args = q.get("args", [""])[0]
    if not VULN_MODE:
        # Fixed: whitelist (framework_get_conflict_url_helper) + FREEPBX_IS_AUTH.
        return 200, NOT_ALLOWED, "text/html; charset=utf-8"
    if fn in PHP_FUNCS:
        return 200, json.dumps(PHP_FUNCS[fn](args)), "application/json"
    return 200, "null", "application/json"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Set-Cookie", "PHPSESSID=9n3k1q0v7c2m5h8a4t6r1b2d30; path=/")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path, _, query = self.path.partition("?")
        if HONEYPOT:
            self._send(200, "<html><body><pre>GET " + unquote_plus(self.path) + " HTTP/1.0</pre></body></html>")
            return
        if path == "/admin/config.php":
            body = ""
            if self.command == "POST":
                n = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(n).decode("latin-1") if n else ""
            res = api_handler(query, body)
            if res is None:
                self._send(200, PAGE.format(nav="", content="<h2>FreePBX Administration</h2>"))
            else:
                self._send(*res)
            return
        if (path == ROOT and "login=" in query) or path == "/panel/index_amp.php":
            q = parse_qs(query, keep_blank_values=True)
            val = q.get("login" if path == ROOT else "context", [""])[0]
            # CVE-2012-4870: vulnerable releases echo the parameter raw; fixed ones escape it.
            shown = val if VULN_MODE else html.escape(val)
            attr = "'" if path == ROOT else '"'
            self._send(200, PAGE.format(nav="", content=f"<form action={attr}x{attr} value={attr}{shown}{attr}>{shown}</form>"))
            return
        if path in ("/recordings/", ROOT):
            cookie = get_cookie(self.headers.get("Cookie"), "ari_auth")
            auth = False
            if cookie is not None:
                auth = vulnerable_auth(cookie) if VULN_MODE else patched_auth(cookie)
            if auth:
                body = PAGE.format(nav=NAV.format(root=ROOT), content=ADMIN_CONTENT)
            else:
                body = PAGE.format(nav="", content=LOGIN.format(root=ROOT))
            self._send(200, body)
        else:
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)   # HTTP:80 + HTTPS:443 (cert from the base image)
