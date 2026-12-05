#!/usr/bin/env python3
# Mock for CVE-2018-12909 — webgrind fileviewer arbitrary local file read.
#
# WEBGRIND_MODE
#   vuln    : webgrind 1.0–1.7.x. <WEBGRIND_DIR>/index.php?op=fileviewer&file=<p>
#             prints highlight_file(<p>) for any existing file, split on
#             "<br />" with line numbers like templates/fileviewer.phtml; a
#             missing file gives "<p> does not exist.".
#   patched : webgrind 1.8.0+ with the default exposeServerFile() (deny all):
#             "<p> is not readable. Modify exposeServerFile() ...".
#   blanket : a tarpit that prints /etc/passwd on every fileviewer request —
#             the feed's absent-file control must keep it from being reported.
# WEBGRIND_OS
#   linux (default) : /etc/passwd exists.
#   windows         : only c:/windows/win.ini exists.
#   windows-bootini : only c:/boot.ini exists — the feed's boot.ini fallback.
# WEBGRIND_DIR
#   install path, default "/webgrind"; every other path answers 404.
# WEBGRIND_TEMPLATE
#   v1.0 (default) : 1.0 fileviewer template, PHP < 8.3 highlight_file()
#                    ("<br />" line breaks, "&nbsp;" for spaces).
#   v1.5-php83     : 1.5–1.7 table template on PHP 8.3: substr(highlight_file(),
#                    36, -15) assumes the old 36-character prefix, so with PHP
#                    8.3's 34-character "<pre><code style=...>" prefix the
#                    first two characters of the file are lost ("ot:x:0:0:").
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("WEBGRIND_MODE", "patched")
OS = os.environ.get("WEBGRIND_OS", "linux")
DIR = os.environ.get("WEBGRIND_DIR", "/webgrind")
TEMPLATE = os.environ.get("WEBGRIND_TEMPLATE", "v1.0")
VERSION = "1.8.0" if MODE == "patched" else ("1.5.0" if TEMPLATE == "v1.5-php83" else "1.0")

# Benign canned system files (no real secret; root's field is the shadow "x").
PASSWD = (
    "root:x:0:0:root:/root:/bin/bash\n"
    "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
    "www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\n"
    "nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin\n"
)
WIN_INI = (
    "; for 16-bit app support\r\n"
    "[fonts]\r\n"
    "[extensions]\r\n"
    "[mci extensions]\r\n"
    "[files]\r\n"
    "[Mail]\r\n"
    "MAPI=1\r\n"
)
BOOT_INI = (
    "[boot loader]\r\n"
    "timeout=30\r\n"
    "default=multi(0)disk(0)rdisk(0)partition(1)\\WINDOWS\r\n"
    "[operating systems]\r\n"
    "multi(0)disk(0)rdisk(0)partition(1)\\WINDOWS=\"Windows Server 2003\" /fastdetect\r\n"
)
if OS == "windows":
    FILES = {"c:/windows/win.ini": WIN_INI}
elif OS == "windows-bootini":
    FILES = {"c:/boot.ini": BOOT_INI}
else:
    FILES = {"/etc/passwd": PASSWD}

INDEX = (
    "<!DOCTYPE HTML PUBLIC \"-//W3C//DTD HTML 4.01 Transitional//EN\"\n"
    "\t\"http://www.w3.org/TR/html4/loose.dtd\">\n<html>\n<head>\n"
    "\t<title>webgrind</title>\n"
    "\t<link rel=\"stylesheet\" type=\"text/css\" href=\"styles/style.css\">\n"
    "</head>\n<body>\n<div id=\"head\"><div id=\"logo\">"
    "<h1>webgrind<sup style=\"font-size:10px\">v%s</sup></h1>"
    "<p>profiling in the browser</p></div></div>\n</body>\n</html>\n" % VERSION
)


def lookup(path):
    p = path.replace("\\", "/")
    if p.lower().startswith("c:"):
        p = p.lower()
    else:
        p = "/" + p.lstrip("/")
    return FILES.get(p)


def highlight(content):
    # PHP < 8.3 highlight_file() of a file without "<?php": one inline-HTML
    # span, newlines turned into "<br />", "&nbsp;" for runs of spaces.
    body = html.escape(content.replace("\r\n", "\n"), quote=False).replace(" ", "&nbsp;")
    return '<code><span style="color: #000000">\n' + body.replace("\n", "<br />") + "</span>\n</code>"


def highlight_php83(content):
    # PHP 8.3 highlight_file(): <pre><code style=...> and plain newlines.
    body = html.escape(content.replace("\r\n", "\n"), quote=False)
    return '<pre><code style="color: #000000">' + body + "</code></pre>"


def table_lines(content):
    # templates/fileviewer.phtml of 1.5–1.7 on PHP 8.3 (no "<br />", one line).
    code = highlight_php83(content)[36:-15]
    if not code.startswith("<"):
        code = "<span>" + code
    out = ""
    for num, line in enumerate(code.split("<br />"), 1):
        if not line.rstrip().endswith("</span>"):
            line += "</span>"
        out += "<code id='line%d' class='line'>%s</code>" % (num, line)
    return out


def fileviewer(path, content, message):
    out = (
        "<!DOCTYPE HTML PUBLIC \"-//W3C//DTD HTML 4.01 Transitional//EN\"\n<html>\n<head>\n"
        "\t<title>\n\t\twebgrind - fileviewer: %s\n\t</title>\n</head>\n<body>\n"
        "    <div id=\"head\"><div id=\"logo\"><h1>webgrind<sup style=\"font-size:10px\">v%s</sup></h1>"
        "<p>profiling in the browser</p></div></div>\n"
        "    <div id=\"main\">\n    \t<h2>%s</h2>\n        <br>\n"
        "    \t<code style=\"overflow-x: auto; white-space: nowrap\">\n" % (path, VERSION, path)
    )
    if not message and TEMPLATE == "v1.5-php83":
        out += "    \t</code>\n<table border=\"0\"><tr><td valign=\"top\" nowrap=\"nowrap\">" + table_lines(content) + "</td></tr></table>\n"
    elif not message:
        hl = highlight(content).replace("<code>", "").replace("</code>", "")
        for num, line in enumerate(hl.split("<br />"), 1):
            out += "                <span class=\"num\" >%d</span>\n    \t\t\t%s\n    \t\t\t<br>\n" % (num, line)
        out += "    \t</code>\n"
    else:
        out += "        \t<p><b>%s</b></p>\n" % message
    return out + "    </div>\n</body>\n</html>"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parts = urlsplit(self.path)
        if parts.path not in (DIR + "/index.php", DIR + "/"):
            self._send(404, "<html><body><h1>404 Not Found</h1></body></html>")
            return
        q = dict(parse_qsl(parts.query, keep_blank_values=True))
        if q.get("op") != "fileviewer":
            self._send(200, INDEX)
            return
        f = q.get("file", "")
        if not f:
            self._send(200, fileviewer("", None, "No file to view"))
            return
        if MODE == "blanket":
            self._send(200, fileviewer(f, PASSWD, ""))
            return
        if MODE == "patched":
            msg = ("<tt>%s</tt> is not readable. Modify <tt>exposeServerFile()</tt> "
                   "in <tt>webgrind/config.php</tt> to grant access." % html.escape(f))
            # $file is false by the time the template echoes it.
            self._send(200, fileviewer("", None, msg))
            return
        content = lookup(f)
        if content is None:
            self._send(200, fileviewer(f, None, f + " does not exist."))
        else:
            self._send(200, fileviewer(f, content, ""))

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        self.rfile.read(length)
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
