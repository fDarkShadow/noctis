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

CVE-2013-1641 (download_selected zip path traversal; POST action=download_selected
with selitems[]= entries, p_user/p_pass in the same request). Modes:
  zip          QuiXplorer 2.5.4 with require_login = false: every ../ in selitems[]
               is followed, an existing file is streamed into a zip under the name
               given; a missing one gives the HTML "does not exist" error.
  zip_login    same, require_login = true: needs p_user=admin p_pass=noctis in the
               request, else the login page.
  zip_flat     zip with src/ copied to /quixplorer/ (index.php only there).
  zip_win      zip on Windows: only /windows/win.ini exists, not /etc/passwd.
  zip_patched  QuiXplorer 2.5.5+: ".." in an item is refused ("access denied"), the
               login is still honoured when sent.
  zip_always   a honeypot that answers a zip archive for any selitems[] (even a
               nonexistent file) — the nonexistent-file control must reject it.
The image's default `patched` mode behaves as zip_patched on this action, `vuln` as
the login-gated 2.5.x of the XSS feed (login page, no zip).
"""
import html
import os
import io
import posixpath
import zipfile
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("QUIXPLORER_MODE", "patched")
PATHS = ("/src/index.php", "/quixplorer/src/index.php")
FLAT_PATHS = ("/quixplorer/index.php",)
OLD_VERSIONS = {"old23": "2.3", "old22": "2.2"}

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


ZIP_HOME = "/var/www/quixplorer/home"
ZIP_FILES = {
    "/etc/passwd": b"root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n",
    "/windows/win.ini": b"; for 16-bit app support\r\n[fonts]\r\n[extensions]\r\n[mci extensions]\r\n",
}
ZIP_MODES = ("zip", "zip_login", "zip_flat", "zip_win", "zip_patched", "zip_always", "patched")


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

    def do_GET(self):
        parts = urlsplit(self.path)
        q = parse_qs(parts.query, keep_blank_values=True)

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

    def _download_selected(self, parts):
        """POST index.php?action=download_selected (fun_down.php, QuiXplorer 2.5.4)."""
        length = int(self.headers.get("Content-Length", "0") or 0)
        form = parse_qs(self.rfile.read(length).decode("latin-1"), keep_blank_values=True)
        paths = ("/quixplorer/index.php",) if MODE == "zip_flat" else ("/src/index.php", "/quixplorer/src/index.php")
        if parts.path not in paths:
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")
            return
        login_page = HEAD.format(title="Login") + LOGIN.format(link=parts.path + "?action=login") + FOOTER25.format(login="")
        creds = form.get("p_user", [""])[0] == "admin" and form.get("p_pass", [""])[0] == "noctis"
        if MODE == "zip_login" and not creds:
            self._send(200, login_page)
            return
        items = form.get("selitems[]", [])
        if MODE == "zip_patched" or MODE == "patched":
            if not creds:
                self._send(200, login_page)
            else:
                self._send(200, HEAD.format(title="Error") + "<p>You are not allowed to access this item</p>" + FOOTER25.format(login=""))
            return
        if not items:
            self._send(200, HEAD.format(title="Error") + "<p>You haven't selected any items</p>" + FOOTER25.format(login=""))
            return
        if len(items) == 1:
            # count == 1 && is_file(): download_item() takes basename($item) inside
            # home_dir -> "<name>: file does not exist".
            self._send(200, HEAD.format(title="Error") + "<p>%s: file does not exist</p>" % html.escape(posixpath.basename(items[0])) + FOOTER25.format(login=""))
            return
        files = {"/windows/win.ini": ZIP_FILES["/windows/win.ini"]} if MODE == "zip_win" else {"/etc/passwd": ZIP_FILES["/etc/passwd"]}
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
            for item in items:
                real = posixpath.normpath(ZIP_HOME + "/" + item)
                data = files.get(real)
                if data is None and MODE == "zip_always":
                    data = b"x"
                if data is None:
                    self._send(200, HEAD.format(title="Error") + "<p>%s/%s does not exist</p>" % (ZIP_HOME, html.escape(item)) + FOOTER25.format(login=""))
                    return
                info = zipfile.ZipInfo(item)
                info.compress_type = zipfile.ZIP_DEFLATED
                z.writestr(info, data)
        body = buf.getvalue()
        self.send_response(200)
        self.send_header("Content-Type", "application/x-zip")
        self.send_header("Content-Disposition", 'attachment; filename="downloads.zip"')
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        parts = urlsplit(self.path)
        if MODE in ZIP_MODES and parse_qs(parts.query).get("action") == ["download_selected"]:
            self._download_selected(parts)
            return
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
