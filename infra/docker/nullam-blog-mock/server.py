#!/usr/bin/env python3
# Mock for Nullam Blog 0.1.2 (CVE-2009-3664 / CVE-2009-3665 / CVE-2009-3666).
#
# Modelled on the real index.php / pages/*.php of nullam-0.1.2 (vulnerable)
# and nullam-0.1.3 (fixed), both from SourceForge:
#   index.php   $include = "./pages/" . $_GET['p'] . ".php";              (p)
#               $include = "./pages/custom/" . $_GET['s'] . ".html";      (s)
#               p → include($include) runs BEFORE the page is rendered, so
#               the included file comes first in the reply, then header.tpl,
#               then a fatal error ($pageSmarty is not set);
#               s → file_get_contents($include) goes raw into custom.tpl.
#               PHP < 5.3.4 cuts a path at "\0", so "%00" drops the suffix.
#               0.1.3 wraps both values in basename().
#   register.php ?p=register&v=…  runs
#               UPDATE `users` SET `verified`=1 WHERE `verifyHash`='<v>' LIMIT 1;
#               SELECT `uname`,`verified` FROM `users` WHERE `verifyHash`='<v>' LIMIT 1;
#               and prints "User <uname> successfully verified! …" for one row.
#               0.1.3 only runs it when v is alphanumeric (else the form).
#   error.php   ?p=error&e=…  prints "Error <e> occured!" in error.tpl
#               (<p style="text-align:center;color:red;">ERROR: …</p>);
#               0.1.3 casts e to an integer.
#
# NULLAM_MODE
#   vuln     : 0.1.2 behaviour above. The SQL sink only "evaluates" a
#              UNION SELECT CONCAT(0x…,A*B,0x…),2 of the feed's shape.
#   patched  : 0.1.3 behaviour above.
#   blanket  : 0.1.2 pages, but every p / s value prints /etc/passwd (tarpit) —
#              the file-read feed's absent-file control must keep it clean.
#   honeypot : a fake /etc/passwd for any p / s value ending in etc/passwd —
#              same control.
#   reflect  : 0.1.2 pages without the SQL sink: v is echoed back as typed in
#              "Invalid verification hash <v>!" — the SQLi feed must stay clean.
#   static   : 0.1.2 pages, but the error page always prints the well-known
#              <script>alert('VT-SQL-Injection-Test');</script> whatever e is —
#              the XSS feed (random marker) must stay clean.
#   other    : vuln behaviour, but the pages carry no Nullam template markers
#              (another PHP app with an index.php?p= include) — clean for all.
# NULLAM_OS
#   linux (default) : /etc/passwd exists.
#   windows         : only c:/windows/win.ini exists.
#   windows-bootini : only c:/boot.ini exists.
# NULLAM_SINK
#   both (default) : p and s both read files (0.1.2).
#   s              : only the s file disclosure works (p answers the 404 page),
#                    so the feed's second parameter is exercised on its own.
# NULLAM_DIR
#   install folder, default "" (web root, as the real .htaccess expects);
#   every other path answers 404.
import os
import posixpath
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("NULLAM_MODE", "patched")
OS = os.environ.get("NULLAM_OS", "linux")
DIR = os.environ.get("NULLAM_DIR", "")
SINK = os.environ.get("NULLAM_SINK", "both")
ROOT = ("c:/inetpub/wwwroot" if OS.startswith("windows") else "/var/www/html") + DIR

PASSWD = (
    "root:x:0:0:root:/root:/bin/bash\n"
    "daemon:x:1:1:daemon:/usr/sbin:/bin/sh\n"
    "www-data:x:33:33:www-data:/var/www:/bin/sh\n"
)
WIN_INI = "; for 16-bit app support\r\n[fonts]\r\n[extensions]\r\n[mci extensions]\r\n[files]\r\n"
BOOT_INI = (
    "[boot loader]\r\ntimeout=30\r\n"
    "default=multi(0)disk(0)rdisk(0)partition(1)\\WINDOWS\r\n[operating systems]\r\n"
)
if OS == "windows":
    FILES = {"/windows/win.ini": WIN_INI}
elif OS == "windows-bootini":
    FILES = {"/boot.ini": BOOT_INI}
else:
    FILES = {"/etc/passwd": PASSWD}

UNION = re.compile(
    r"^-?\d*' UNION ALL SELECT CONCAT\(0x([0-9a-f]+),(\d+)\*(\d+),0x([0-9a-f]+)\),2-- -$",
    re.I,
)


def header(title="Nullam"):
    if MODE == "other":
        return "<html><head><title>Site</title></head><body><div id=\"content\">\n"
    return (
        '<!DOCTYPE HTML PUBLIC "-//W3C//DTD HTML 4.01//EN"\n'
        '\t"http://www.w3.org/TR/html4/strict.dtd">\n<html>\n<head>\n'
        '\t<meta http-equiv="content-type" \n\t\tcontent="text/html;charset=utf-8" >\n'
        f"\t<title>{title}</title>\n"
        '\t<meta name="description" content="Nullam: .">\n'
        '\t<meta name="keywords" content="Nullam, Nothing, null, void, empty, zero, nill, '
        'nada, anime, manga, blog, brisbane, bored, lonley, sad">\n'
        '\t<script type="text/javascript" src="/images/lytebox.js"></script>\n'
        "</head>\n<body>\n<div id=\"wrapper\">\n"
        '\t<div id="nav">\n\t\t<ul>\n\t\t\t<li class="current"><a href="/page/news">News</a></li>\n'
        '\t\t</ul>\n\t\t<a href="/page/register">Register</a>\t</div>\n'
        '\t<div id="floatingBlock">\n\t\t<div id="content">\n\n'
    )


FOOTER = "\t\t</div>\n\t</div>\n<p class=\"caption\">By the blog owner.</p>\n</div>\n</body>\n</html>\n"
FATAL = (
    "<br />\n<b>Fatal error</b>:  Call to a member function display() on a non-object in "
    "<b>" + ROOT + "/index.php</b> on line <b>89</b><br />\n"
)


def resolve(base, value):
    """PHP < 5.3.4 path handling: cut at NUL, then resolve "..".  None = absent."""
    full = (base + value).split("\0", 1)[0].replace("\\", "/")
    if OS.startswith("windows"):
        full = full[len("c:"):] if full.lower().startswith("c:") else full
        full = full.lower()
    norm = posixpath.normpath(full)
    if MODE == "blanket":
        return PASSWD
    if MODE == "honeypot":
        return PASSWD if norm.endswith("etc/passwd") else None
    return FILES.get(norm)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode("utf-8", "replace")
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("X-Powered-By", "PHP/5.2.6")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _page(self, inner, title="Nullam", code=200):
        self._send(code, header(title) + inner + FOOTER)

    def do_GET(self):
        parts = urlsplit(self.path)
        if parts.path not in (DIR + "/index.php", DIR + "/"):
            self._send(404, "<h1>Not Found</h1>")
            return
        q = dict(parse_qsl(parts.query, keep_blank_values=True))
        patched = MODE == "patched"

        if "s" in q:
            s = q["s"]
            if patched:
                s = posixpath.basename(s.split("\0", 1)[0])
            content = resolve(ROOT + "/pages/custom/", s + ".html") if not patched else None
            if content is None:
                content = ("<br />\n<b>Warning</b>:  file_get_contents(./pages/custom/"
                           + posixpath.basename(s) + ".html): failed to open stream<br />\n")
            self._page(content, title="Nullam: " + s.split("\0", 1)[0].title())
            return

        p = q.get("p")
        if p is None or p == "news":
            self._page("<h2>Welcome</h2>\n<p>First post.</p>\n")
            return
        if p == "error":
            e = q.get("e", "")
            if patched:
                m = re.match(r"\s*[+-]?\d+", e)
                e = str(int(m.group(0))) if m else "0"
            elif MODE == "static":
                e = "<script>alert('VT-SQL-Injection-Test');</script>"
            self._page('\t<p style="text-align:center;color:red;">ERROR: Error '
                       + e + " occured!</p></p>\n")
            return
        if p == "register":
            v = q.get("v")
            if v is None or (patched and not re.match(r"^[A-Za-z0-9]+$", v)):
                self._page('<form method="post" action="/page/register">'
                           '<input name="uname"></form>\n', title="Nullam: Register")
                return
            if MODE == "reflect":
                msg = "Invalid verification hash " + v + "!"
            else:
                m = UNION.match(v) if MODE != "patched" else None
                if m:
                    uname = (bytes.fromhex(m.group(1)).decode("latin-1")
                             + str(int(m.group(2)) * int(m.group(3)))
                             + bytes.fromhex(m.group(4)).decode("latin-1"))
                    msg = ("User " + uname + " successfully verified! you may now login "
                           "using the form on the main page!")
                else:
                    msg = ("Invalid verification hash! If you followed the link you "
                           "received in your email please contact an admin and request "
                           "a new verification email.")
            self._page('\t<p style="text-align:center;">' + msg + "</p>\n",
                       title="Nullam: Verify")
            return

        # any other page: include("./pages/<p>.php")
        if patched or SINK == "s":
            self._page('\t<p style="text-align:center;color:red;">ERROR: 404! Page not found!'
                       "</p>\n", code=404)
            return
        content = resolve(ROOT + "/pages/", p + ".php")
        if content is None:
            warn = ("<br />\n<b>Warning</b>:  include(./pages/" + p.split("\0", 1)[0]
                    + ") [function.include]: failed to open stream: No such file or "
                    "directory in <b>" + ROOT + "/index.php</b> on line <b>56</b><br />\n")
            self._send(200, warn + header() + FATAL)
            return
        self._send(200, content + header() + FATAL)

    def do_HEAD(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
