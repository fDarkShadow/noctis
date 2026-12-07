#!/usr/bin/env python3
"""QuiXplorer web file manager mock — CVE-2013-1642.

The login page of QuiXplorer (src/_include/login.php) builds its form action
with make_link() (src/_include/fun_extra.php), which appends the `order` and
`srt` query values to the URL as-is:

    <FORM name="login" action="http://HOST/src/index.php?action=login&order=name&srt=<srt>" method="post">

and the footer repeats the same link for its "Login" anchor (show_login()).

QUIXPLORER_MODE:
  vuln       QuiXplorer 2.5.x (require_login = true, the default): login page
             with `order` / `srt` copied raw into the form action and the
             footer link, footer "QuiXplorer Version 2.5.3 (BETA)".
  vuln24     QuiXplorer 2.4.x: same raw reflection, older page layout and
             footer "QuiXplorer 2.4.3" (no "Version" word).
  nologin    QuiXplorer 2.5.x with require_login = false: the directory
             listing is shown, its toolbar links built by make_link() carry
             `srt` raw.
  flat       QuiXplorer 2.5.x installed by copying src/ to /quixplorer/:
             same vulnerable login page at /quixplorer/index.php only.
  magicquotes  QuiXplorer 2.5.8 (no stripslashes) under PHP magic_quotes_gpc:
             the reflected quote comes back as \" — still a breakout.
  old23 / old22  QuiXplorer 2.3 / 2.2 (CVE-2011-5005 version feed): the 2.4-style
             page with footer "QuiXplorer 2.3" / "QuiXplorer 2.2".
  patched    a QuiXplorer whose make_link() HTML-escapes the query values
             (htmlspecialchars): the payload comes back as &quot;&gt;&lt;...
  static     a QuiXplorer page that always prints the fixed string
             "><script>alert(document.cookie);</script> — a scan-specific
             marker must be required, the bare string is not proof.
  reflector  not QuiXplorer: any URL is echoed unescaped into a form action
             (generic reflection) — must not be reported.

CVE-2013-1641 (POST ?action=download_selected, selitems[]; virtual file tree:
the home dir /srv/quix/home holds readme.txt, /etc/passwd exists outside it):
  zip        QuiXplorer < 2.5.5 with require_login = true: login admin /
             quixpass99 gives a PHPSESSID session; download_selected zips every
             existing item, "../" included; a missing one prints "<path> does
             not exist".
  zipnologin same with require_login = false (no session needed).
  zippatched QuiXplorer 2.5.5: an item that leaves the home dir is refused
             ("You are not allowed to access this item").
  zipalways  zips whatever it is asked for, existing or not — the control
             request must stop a finding.

CVE-2009-1911 (QuiXplorer 2.3.2 / TinyWebGallery 1.7.6, admin/index.php?lang=, NUL
byte cuts the ".php" suffix; web root /var/www/twg/admin, /etc/passwd + /windows/win.ini
exist):
  twg        vulnerable: lang is required from admin/_lang/ and a non-PHP file is
             printed into the admin page; an unknown language falls back to en.
  twgwin     same, Windows host: only /windows/win.ini exists.
  twgpatched lang is reduced to a known language name (no inclusion).
  twgalways  prints a password file for every lang value — the control request
             must stop a finding.
"""
import html
import io
import os
import posixpath
import zipfile
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("QUIXPLORER_MODE", "patched")
PATHS = ("/src/index.php", "/quixplorer/src/index.php")
FLAT_PATHS = ("/quixplorer/index.php",)
OLD_VERSIONS = {"old23": "2.3", "old22": "2.2"}

TWG_MODES = ("twg", "twgwin", "twgpatched", "twgalways")
TWG_PATHS = ("/admin/index.php", "/twg/admin/index.php")
TWG_ROOT = "/var/www/twg/admin/_lang"
TWG_FILES = {
    "/etc/passwd": b"root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n",
    "/windows/win.ini": b"; for 16-bit app support\r\n[fonts]\r\n[extensions]\r\n[mci extensions]\r\n",
}

ZIP_MODES = ("zip", "zipnologin", "zippatched", "zipalways")
HOME = "/srv/quix/home"
FILES = {
    "/srv/quix/home/readme.txt": b"QuiXplorer test file\n",
    "/etc/passwd": b"root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n",
}
SESSION = "PHPSESSID=0123456789abcdef0123456789abcdef"
ZIP_USER, ZIP_PASS = "admin", "quixpass99"

HEAD = """<HTML lang="en" dir="ltr">
<HEAD>
<meta http-equiv="Content-Type" content="text/html; charset=iso-8859-1">
<title>My Download Server</title>
<LINK href="_style/style.css" rel="stylesheet" type="text/css">
</HEAD>
<BODY><center>
<table border="0" width="100%" cellspacing="0" cellpadding="5"><tbody>
<tr><td class="title">{title}</td></tr></tbody></table>
"""

LOGIN = """<BR><TABLE width="300"><TR><TD colspan="2" class="header" nowrap><B>Login to use QuiXplorer</B></TD></TR>
<FORM name="login" action="{link}" method="post">
<TR><TD>Username:</TD><TD align="right"><INPUT name="p_user" type="text" size="25"></TD></TR>
<TR><TD>Password:</TD><TD align="right"><INPUT name="p_pass" type="password" size="25"></TD></TR>
<TR><TD colspan="2" align="right"><INPUT type="submit" value="LOGIN"></TD></TR>
</FORM></TABLE><BR>
"""

FOOTER25 = """    <hr>
    <small>
        <a class="title" href="https://github.com/realtimeprojects/quixplorer" target="_blank"> QuiXplorer Version 2.5.3 (BETA)</a>
   </small>
   <small>Many thanks to Mk111 for its contribution!</small>
   {login}</center>
   </body>
   </html>
"""

FOOTER24 = """
<HR><SMALL><A class="title" href="http://quixplorer.sourceforge.net" target="_blank">QuiXplorer 2.4.3</A> - Copyright &copy; 2002-2004 The QuiX project</SMALL>
</center></BODY></HTML>
"""


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=iso-8859-1"):
        if isinstance(body, str):
            body = body.encode("latin-1", "replace")
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _make_link(self, script, action, q):
        """make_link() from src/_include/fun_extra.php (order/srt appended raw)."""
        order = q.get("order", ["name"])[0] or "name"
        srt = q.get("srt", ["yes"])[0] or "yes"
        if MODE == "patched":
            order, srt = html.escape(order), html.escape(srt)
        elif MODE == "magicquotes":
            order, srt = (v.replace("\\", "\\\\").replace("'", "\\'").replace('"', '\\"') for v in (order, srt))
        host = self.headers.get("Host", "localhost")
        return "http://%s%s?action=%s&order=%s&srt=%s" % (host, script, action, order, srt)

    def _twg(self, parts, q):
        """admin/index.php of TinyWebGallery 1.7.6 (QuiXplorer 2.3.2 admin)."""
        if parts.path not in TWG_PATHS:
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")
            return
        lang = q.get("lang", ["en"])[0]
        content = b""
        if MODE == "twgalways" and "lang" in q:
            content = TWG_FILES["/etc/passwd"]
        elif MODE in ("twg", "twgwin"):
            lang = lang.split("\x00")[0]  # old PHP: NUL ends the file name
            absp = posixpath.normpath(TWG_ROOT + "/" + lang)
            if MODE == "twgwin":
                absp = absp if absp == "/windows/win.ini" else ""
            content = TWG_FILES.get(absp, b"")
        body = (b"<html><head><title>TinyWebGallery Admin</title></head><body>\n"
                b"<h2>Login</h2><form method=\"post\"><input name=\"user\"><input type=\"password\" name=\"pw\"></form>\n"
                + content + b"</body></html>")
        self._send(200, body)

    def do_GET(self):
        parts = urlsplit(self.path)
        q = parse_qs(parts.query, keep_blank_values=True)

        if MODE in TWG_MODES:
            self._twg(parts, q)
            return

        if MODE == "reflector":
            self._send(200, '<html><body><form action="%s" method="post"></form></body></html>' % self.path)
            return

        if parts.path not in (FLAT_PATHS if MODE == "flat" else PATHS):
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")
            return
        script = parts.path

        if MODE == "static":
            body = (HEAD.format(title="Login")
                    + LOGIN.format(link=script + "?action=login")
                    + '<!-- "><script>alert(document.cookie);</script> -->\n'
                    + FOOTER25.format(login=""))
            self._send(200, body)
            return

        if MODE == "nologin":
            body = HEAD.format(title="Directory: /")
            body += '<TABLE><TR><TD><A HREF="%s"><IMG border="0" src="_img/_up.gif" ALT="UP"></A></TD>' % \
                self._make_link(script, "list", q)
            body += '<TD><A HREF="javascript:location.reload();"><IMG src="_img/_refresh.gif" ALT="RELOAD"></A></TD></TR></TABLE>\n'
            body += FOOTER25.format(login="")
            self._send(200, body)
            return

        link = self._make_link(script, "login", q)
        body = HEAD.format(title="Login") + LOGIN.format(link=link)
        if MODE == "vuln24":
            body += FOOTER24
        elif MODE in OLD_VERSIONS:
            body += FOOTER24.replace("QuiXplorer 2.4.3", "QuiXplorer " + OLD_VERSIONS[MODE])
        else:
            body += FOOTER25.format(login='<small> - <a href="%s">LOGIN</a></small>' % link)
        self._send(200, body)

    def _error_page(self, msg):
        self._send(200, HEAD.format(title="Error") + "<BR><B>" + html.escape(msg) + "</B><BR>" + FOOTER25.format(login=""))

    def _zip_post(self, parts, form):
        """index.php of QuiXplorer <= 2.5.4 / 2.5.5 for the download_selected action."""
        q = parse_qs(parts.query, keep_blank_values=True)
        action = q.get("action", [""])[0]
        authed = SESSION in (self.headers.get("Cookie") or "")
        if action == "login":
            ok = form.get("p_user", [""])[0] == ZIP_USER and form.get("p_pass", [""])[0] == ZIP_PASS
            body = HEAD.format(title="Directory: /") + FOOTER25.format(login="")
            raw = body.encode("latin-1")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=iso-8859-1")
            self.send_header("Content-Length", str(len(raw)))
            if ok:
                self.send_header("Set-Cookie", SESSION + "; path=/")
            self.end_headers()
            self.wfile.write(raw)
            return
        if MODE != "zipnologin" and not authed:
            self._send(200, HEAD.format(title="Login") + LOGIN.format(link=parts.path + "?action=login")
                       + FOOTER25.format(login=""))
            return
        if action != "download_selected":
            self._send(200, HEAD.format(title="Directory: /") + FOOTER25.format(login=""))
            return
        items = form.get("selitems[]", [])
        if not items:
            self._error_page("You must select at least one item.")
            return
        if len(items) == 1:
            # one existing file is downloaded through download_item() (basename only)
            self._error_page(posixpath.basename(items[0]) + ": file does not exist")
            return
        entries = []
        for item in items:
            absp = posixpath.normpath(HOME + "/" + item)
            if MODE == "zippatched" and not (absp == HOME or absp.startswith(HOME + "/")):
                self._error_page("You are not allowed to access this item")
                return
            if MODE != "zipalways" and absp not in FILES:
                self._error_page(absp + " does not exist")
                return
            entries.append((item, FILES.get(absp, b"x" * 64)))
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
            for name, data in entries:
                z.writestr(zipfile.ZipInfo(name), data)
        raw = buf.getvalue()
        self.send_response(200)
        self.send_header("Content-Type", "application/x-zip")
        self.send_header("Content-Disposition", 'attachment; filename="downloads.zip"')
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_POST(self):
        if MODE in ZIP_MODES:
            parts = urlsplit(self.path)
            if parts.path in PATHS:
                n = int(self.headers.get("Content-Length") or 0)
                form = parse_qs(self.rfile.read(n).decode("latin-1"), keep_blank_values=True)
                self._zip_post(parts, form)
            else:
                self._send(404, "<html><body><h1>Not Found</h1></body></html>")
            return
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
