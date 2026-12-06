#!/usr/bin/env python3
# Mock for CVE-2010-1266 — WebMaid CMS 0.2-6 Beta file inclusion.
#
# Real 0.2-6 Beta source (WEBMAID02-6B_19012007.zip):
#   config/headers.php   $com = $_GET['com']; $cid = $_GET['cid']; $id = $_GET['id'];
#   cArticle.php         include ("$template/top.php");
#                        include ("./com/$com/$cid/$id.txt");
#                        include ("$template/footer.php");
#   template/wm025/footer.php   ... include ("$modules"); ... include ("$copyright"); ...
#     ($copyright / $modules only come from the request when footer.php is
#     requested directly with register_globals on: through cArticle.php,
#     config/variables.php sets them to ./include/copyright.php / modules.php.)
# include() prints a file with no PHP tags as-is; a failed include only warns
# (display_errors off here), so the page around it is still sent with 200.
#
# WEBMAID_MODE
#   vuln     : PHP < 5.3.4, magic_quotes_gpc off, register_globals on — the NUL
#              byte cuts the cArticle path, the footer includes $copyright.
#   modern   : PHP >= 5.3.4, register_globals off — a NUL path never opens,
#              the footer includes nothing, but cArticle still traverses to
#              any *.txt (the feed's license.txt branch).
#   noarticle: as vuln but cArticle.php was deleted (404) — only the footer
#              branch can fire.
#   patched  : cArticle keeps only [A-Za-z0-9_] in com/cid/id and
#              register_globals is off — nothing outside com/ is ever read.
#   blanket  : a tarpit printing /etc/passwd + the license on every request.
#   honeypot : serves a fake file for any com/copyright ENDING in etc/passwd
#              (or cArticle requests ending in tiny_mce + id=license), whatever
#              the directories before it.
# WEBMAID_OS     linux (default) | windows (only c:/windows/win.ini)
#                | windows-bootini (only c:/boot.ini)
# WEBMAID_DIR    WebMaid folder, default "/webmaid"; anything else answers 404.
import os
import posixpath
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("WEBMAID_MODE", "patched")
OS = os.environ.get("WEBMAID_OS", "linux")
DIR = os.environ.get("WEBMAID_DIR", "/webmaid")
WIN = OS.startswith("windows")
APP_DIR = ("c:/inetpub/wwwroot" if WIN else "/var/www/html") + DIR

PASSWD = (
    "root:x:0:0:root:/root:/bin/bash\n"
    "daemon:x:1:1:daemon:/usr/sbin:/bin/sh\n"
    "www-data:x:33:33:www-data:/var/www:/bin/sh\n"
)
WIN_INI = "; for 16-bit app support\r\n[fonts]\r\n[extensions]\r\n[mci extensions]\r\n[files]\r\n[Mail]\r\nMAPI=1\r\n"
BOOT_INI = (
    "[boot loader]\r\ntimeout=30\r\ndefault=multi(0)disk(0)rdisk(0)partition(1)\\WINDOWS\r\n"
    "[operating systems]\r\nmulti(0)disk(0)rdisk(0)partition(1)\\WINDOWS=\"Windows Server 2003\" /fastdetect\r\n"
)
# First lines of admin/tinymce/jscripts/tiny_mce/license.txt as shipped.
LICENSE = (
    "\t\t  GNU LIBRARY GENERAL PUBLIC LICENSE\n"
    "\t\t       Version 2, June 1991\n\n"
    " Copyright (C) 1991 Free Software Foundation, Inc.\n"
    " 59 Temple Place, Suite 330, Boston, MA  02111-1307  USA\n"
)
FAQ = "<h2>FAQ</h2>\n<p>WebMaid is a PHP and XML based CMS.</p>\n"

FILES = {
    APP_DIR.lower() + "/admin/tinymce/jscripts/tiny_mce/license.txt": LICENSE,
    APP_DIR.lower() + "/com/com_article/articles/faq.txt": FAQ,
}
if OS == "windows":
    FILES["c:/windows/win.ini"] = WIN_INI
elif OS == "windows-bootini":
    FILES["c:/boot.ini"] = BOOT_INI
else:
    FILES["/etc/passwd"] = PASSWD

TOP = (
    "<!DOCTYPE HTML PUBLIC \"-//W3C//DTD HTML 4.01 Transitional//EN\">\n<html>\n<head>\n"
    "<title>webMAID CMS V0.2-6 Beta</title>\n"
    "<link href=\"./template/wm025/wm025.css\" rel=\"stylesheet\" type=\"text/css\">\n"
    "</head>\n<body>\n<div class=\"container\">\n<div class=\"body\">\n<div class=\"body_inline\">\n"
)
FOOT_HEAD = "</div>\n</div>\n<div class=\"menu_right\">\n"
FOOT_MID = (
    "</div>\n<div class=\"body_footer\"><div class=\"body_footer_inline\"><div align=\"left\">\n"
    "<br />\n<a href=\"#top\">Go to top of page</a> | Site root\n"
    "<br />\nCopyright 1900 &copy; 2200 YOUR COMPANY. All rights reserved<br />\n"
    "Site design and sitesolutions by zOap\n</div>\n"
)
FOOT_TAIL = "</div></div>\n</div>\n</body>\n</html>\n"


def include(path):
    """PHP include() of path relative to the WebMaid folder (lexical .. like
    PHP's own path handling). Returns printed content or None."""
    if path is None or path == "":
        return None
    p = path.replace("\\", "/")
    if WIN:
        low = p.lower()
        if low.startswith("c:"):
            full = low[2:]
        elif low.startswith("/"):
            full = low
        else:
            full = APP_DIR[2:].lower() + "/" + low
        key = "c:" + posixpath.normpath("/" + full.lstrip("/"))
    else:
        if not p.startswith("/"):
            p = APP_DIR + "/" + p
        key = posixpath.normpath("/" + p.lstrip("/"))
    return FILES.get(key.lower())


def nul(path, old_php):
    if "\0" not in path:
        return path
    return path.split("\0")[0] if old_php else None


def footer(params, regglobals):
    copyright_ = params.get("copyright", "") if regglobals else ""
    modules = params.get("modules", "") if regglobals else ""  # direct request only
    old = MODE in ("vuln", "noarticle")
    return (FOOT_HEAD + (include(nul(modules, old)) or "") + FOOT_MID
            + (include(nul(copyright_, old)) or "") + FOOT_TAIL)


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

    def do_GET(self):
        parts = urlsplit(self.path)
        params = dict(parse_qsl(parts.query, keep_blank_values=True))
        article = DIR + "/cArticle.php"
        foot = DIR + "/template/wm025/footer.php"
        if parts.path not in (article, foot) or (MODE == "noarticle" and parts.path == article):
            self._send(404, "<html><body><h1>404 Not Found</h1></body></html>")
            return
        if MODE == "blanket":
            self._send(200, TOP + PASSWD + LICENSE + FOOT_TAIL)
            return
        if MODE == "honeypot":
            com = params.get("com", "").split("\0")[0]
            cp = params.get("copyright", "")
            fake = ""
            if com.endswith("etc/passwd") or cp.endswith("etc/passwd"):
                fake = PASSWD
            elif com.endswith("tiny_mce") and params.get("id") == "license":
                fake = LICENSE
            self._send(200, TOP + fake + FOOT_TAIL)
            return
        regglobals = MODE in ("vuln", "noarticle")
        if parts.path == foot:
            self._send(200, footer(params, regglobals))
            return
        com, cid, id_ = params.get("com", ""), params.get("cid", ""), params.get("id", "")
        if MODE == "patched":
            com, cid, id_ = (re.sub(r"[^A-Za-z0-9_]", "", v) for v in (com, cid, id_))
        path = nul("./com/%s/%s/%s.txt" % (com, cid, id_), MODE == "vuln")
        # config/variables.php fixes $copyright / $modules for cArticle.php.
        self._send(200, TOP + (include(path) or "") + footer({}, False))

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        self.rfile.read(length)
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
