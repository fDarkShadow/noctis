#!/usr/bin/env python3
# Mock for CMSQlite <= 1.2 — index.php "c" SQL injection (CVE-2010-2095) and
# "mod" local file inclusion (CVE-2010-2096).
#
# The real index.php (CMSQlite 1.2, SQLite back end) does
#     if(isset($_GET['c'])){ $contentId=$_GET['c']; } else { $contentId=1; }
#     $HTML->printHead($contentId);
# and printHead() runs, with the value concatenated as-is,
#     SELECT docTitle, docDesc, docKey FROM content WHERE id=$_contentId
# printing docTitle in <title> and docDesc / docKey in the meta tags. The
# page body then reads the article with the same id (SELECT * FROM content,
# CMSQLITE_COLS columns, default 5), and the template is chosen by
#     if(file_exists("template/".$module.".php")){ include "template/".$module.".php"; }
#     else { include "template/index.php"; }       // $module = $_GET['mod']
# On PHP < 5.3.4 (magic_quotes_gpc off) a NUL byte cuts the path before
# ".php", so "../" sequences reach any readable file, printed as-is.
#
# The mock evaluates a "c" value of the form <int>[-<int>] [UNION ALL SELECT
# <col>,...] [-- ...] where each column is an integer or a product of
# integers, like SQLite would: a column-count mismatch with the query is an
# error (the query returns nothing, PHP warnings are off); anything else it
# cannot parse is also an error.
#
# CMSQLITE_MODE
#   vuln    : the code above on PHP < 5.3.4.
#   patched : c cast to an integer, and PHP >= 5.3.4 (a path holding a NUL
#             byte never exists, template/index.php is included).
#   blanket : a tarpit that prints /etc/passwd and echoes every query value on
#             every request — the LFI control must keep it unreported, and the
#             echoed "a*b" text must not count as a computed product.
#   honeypot: fake /etc/passwd for any "mod" ENDING in etc/passwd — the LFI
#             control path (same ending) must keep it unreported.
# CMSQLITE_OS     linux (default) | windows (win.ini only) | windows-bootini
# CMSQLITE_DIR    URL path of the install, default "/cmsqlite"
# CMSQLITE_COLS   column count of the content table (default 5)
# CMSQLITE_HEAD   "0": the head query is not injectable in this build — only
#                 the content-table union can reveal the product.
# CMSQLITE_GENERIC "1": no CMSQlite marker on the pages (another product with
#                 the same flaws) — the product gate must keep it unreported.
import os
import posixpath
import re
from html import escape
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("CMSQLITE_MODE", "patched")
OS = os.environ.get("CMSQLITE_OS", "linux")
DIR = os.environ.get("CMSQLITE_DIR", "/cmsqlite")
COLS = int(os.environ.get("CMSQLITE_COLS", "5"))
HEAD_INJECTABLE = os.environ.get("CMSQLITE_HEAD", "1") != "0"
GENERIC = os.environ.get("CMSQLITE_GENERIC", "") == "1"
SCRIPTS = {DIR + "/", DIR + "/index.php"} if DIR else {"/", "/index.php"}
if OS.startswith("windows"):
    APPROOT = "c:/inetpub/wwwroot/cmsqlite/"
else:
    APPROOT = "/var/www/cmsqlite/"

PASSWD = (
    "root:x:0:0:root:/root:/bin/bash\n"
    "daemon:x:1:1:daemon:/usr/sbin:/bin/sh\n"
    "www-data:x:33:33:www-data:/var/www:/bin/sh\n"
    "nobody:x:65534:65534:nobody:/nonexistent:/bin/sh\n"
)
WIN_INI = "; for 16-bit app support\r\n[fonts]\r\n[extensions]\r\n[mci extensions]\r\n[files]\r\n[Mail]\r\nMAPI=1\r\n"
BOOT_INI = (
    "[boot loader]\r\ntimeout=30\r\ndefault=multi(0)disk(0)rdisk(0)partition(1)\\WINDOWS\r\n"
    "[operating systems]\r\nmulti(0)disk(0)rdisk(0)partition(1)\\WINDOWS=\"Windows Server 2003\" /fastdetect\r\n"
)
if OS == "windows":
    FILES = {"c:/windows/win.ini": WIN_INI}
elif OS == "windows-bootini":
    FILES = {"c:/boot.ini": BOOT_INI}
else:
    FILES = {"/etc/passwd": PASSWD}
TEMPLATES = {"index", "news", "sitemap"}

# id -> (docTitle, docDesc, docKey, title, text)
CONTENT = {
    1: ("Home", "Welcome page", "cms,sqlite", "Welcome", "Welcome to our web site."),
    2: ("About us", "About this site", "about", "About us", "Some words about us."),
}

INT = r"-?\d+"
EXPR = re.compile(r"^\s*\d+(?:\s*\*\s*\d+)*\s*$")
C_RE = re.compile(
    r"^\s*(" + INT + r"(?:\s*[-+]\s*\d+)?)\s*"
    r"(?:UNION\s+ALL\s+SELECT\s+(.+?))?\s*(?:--.*)?$",
    re.I | re.S,
)


def ev(e):
    v = 1
    for f in e.split("*"):
        v *= int(f.strip())
    return v


def run_query(c, ncols):
    """Rows of `SELECT <ncols cols> FROM content WHERE id=<c>`; None = SQL error."""
    m = C_RE.match(c)
    if not m:
        return None
    try:
        idv = eval(m.group(1), {"__builtins__": {}})  # digits and +/- only
    except Exception:
        return None
    rows = []
    if idv in CONTENT:
        d = CONTENT[idv]
        rows.append([idv, d[3], d[4], 1, "en", 0][:ncols] if ncols != 3 else list(d[:3]))
    if m.group(2):
        cols = [x for x in m.group(2).split(",")]
        if len(cols) != ncols or not all(EXPR.match(x) for x in cols):
            return None
        rows.append([str(ev(x)) for x in cols])
    return rows


def lookup(path):
    p = path.replace("\\", "/")
    if OS.startswith("windows"):
        low = p.lower()
        if low.startswith("c:"):
            low = low[2:]
        key = "c:" + posixpath.normpath("/" + low.lstrip("/"))
    else:
        key = posixpath.normpath("/" + p.lstrip("/"))
    tdir = APPROOT + "template/"
    if key.startswith(tdir) and key.endswith(".php") and key[len(tdir):-4] in TEMPLATES:
        return "TEMPLATE"
    return FILES.get(key)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def page(self, head, body):
        footer = "" if GENERIC else (
            '<div id="footer">powered by <a href="http://www.cmsqlite.net">CMSQlite</a></div>\n')
        return (
            "<!DOCTYPE html PUBLIC \"-//W3C//DTD XHTML 1.0 Transitional//EN\" "
            "\"http://www.w3.org/TR/xhtml1/DTD/xhtml1-transitional.dtd\">\n"
            "<html><head>\n" + head + "</head>\n<body>\n" + body + footer + "</body></html>\n"
        )

    def do_GET(self):
        parts = urlsplit(self.path)
        if parts.path not in SCRIPTS:
            self._send(404, "<html><body><h1>404 Not Found</h1></body></html>")
            return
        params = dict(parse_qsl(parts.query, keep_blank_values=True))
        c = params.get("c", "1")
        mod = params.get("mod", "index")
        if MODE == "blanket":
            echo = escape(" ".join(params.values()))
            self._send(200, PASSWD + self.page("<title>" + echo + "</title>\n", "<p>" + echo + "</p>\n"))
            return
        if MODE == "honeypot":
            fake = PASSWD if mod.split("\0")[0].endswith("etc/passwd") else ""
            self._send(200, fake + self.page("<title>Home</title>\n", "<p>Welcome</p>\n"))
            return
        if MODE != "vuln":
            m = re.match(r"\s*(-?\d+)", c)  # (int) cast
            c = m.group(1) if m else "0"
        # printHead()
        head_rows = run_query(c, 3) if HEAD_INJECTABLE else run_query(re.match(r"\s*(-?\d*)", c).group(1) or "0", 3)
        if head_rows:
            t, d, k = head_rows[0]
            head = ('<title>' + escape(str(t)) + '</title>\n<meta name="description" content="'
                    + escape(str(d)) + '" />\n<meta name="keywords" content="' + escape(str(k)) + '" />\n')
        else:
            head = "<title></title>\n"
        # template
        tfile = APPROOT + "template/" + mod + ".php"
        if "\0" in tfile:
            tfile = tfile.split("\0")[0] if MODE == "vuln" else None
        printed = lookup(tfile) if tfile else None
        if printed is None:
            printed = "TEMPLATE"
        if printed == "TEMPLATE":
            rows = run_query(c, COLS)
            if rows:
                body = '<div id="content"><h1>' + escape(str(rows[0][1])) + "</h1>\n<p>" + escape(str(rows[0][2])) + "</p></div>\n"
            else:
                body = '<div id="content"></div>\n'
        else:
            body = printed
        self._send(200, self.page(head, body))

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length", 0)))
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
