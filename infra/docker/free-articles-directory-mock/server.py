#!/usr/bin/env python3
# Mock for CVE-2006-1350 — Free Articles Directory (ArticlesOne 99articles) index.php include.
#
# index.php does include($_GET["page"] . ".php"-style suffix) with no filtering.
# On PHP < 5.3.4 a "%00" cuts the suffix, so an absolute path is included and
# printed (a plain text file holds no PHP code).
#
# FAD_MODE
#   vuln       : magic_quotes_gpc off, PHP < 5.3.4 — page is used, cut at the first NUL.
#   magicquotes: NUL arrives escaped, so the suffix stays and the include fails with
#                a PHP warning naming the chosen path (feed's QoD 70 branch).
#   patched    : page is ignored (whitelist), the home page is served.
#   blanket    : tarpit printing /etc/passwd on every index.php request.
# FAD_OS linux (default) | windows (only c:/windows/win.ini)
# FAD_DIR install path, default "/99articles"; other paths answer 404.
import os
import posixpath
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("FAD_MODE", "patched")
OS = os.environ.get("FAD_OS", "linux")
DIR = os.environ.get("FAD_DIR", "/99articles")
DOCROOT = "/var/www" + DIR

PASSWD = (
    "root:x:0:0:root:/root:/bin/bash\n"
    "daemon:x:1:1:daemon:/usr/sbin:/bin/sh\n"
    "www-data:x:33:33:www-data:/var/www:/bin/sh\n"
    "nobody:x:65534:65534:nobody:/nonexistent:/bin/sh\n"
)
WIN_INI = "; for 16-bit app support\r\n[fonts]\r\n[extensions]\r\n[mci extensions]\r\n[files]\r\n"
FILES = {"c:/windows/win.ini": WIN_INI} if OS == "windows" else {"/etc/passwd": PASSWD}

HOME = (
    "<html><body><h1>Free Articles Directory</h1><p>Latest articles</p>"
    '<br>Website Powered by <strong><a href="http://www.ArticlesOne.com">ArticlesOne.com</a></strong>'
    "</body></html>"
)


def warn(path):
    return (
        "<br />\n<b>Warning</b>:  main(%s) [<a href='function.main'>function.main</a>]: "
        "failed to open stream: No such file or directory in <b>%s/index.php</b> on line <b>32</b><br />\n"
        "<br />\n<b>Warning</b>:  main() [<a href='function.include'>function.include</a>]: "
        "Failed opening '%s' for inclusion (include_path='.:/usr/share/php') in "
        "<b>%s/index.php</b> on line <b>32</b><br />\n" % (path, DOCROOT, path, DOCROOT)
    )


def lookup(path):
    p = path.replace("\\", "/")
    if p.lower().startswith("c:"):
        return FILES.get("c:" + posixpath.normpath("/" + p.lower()[2:].lstrip("/")))
    return FILES.get(posixpath.normpath("/" + p.lstrip("/")))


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
        if parts.path != DIR + "/index.php":
            self._send(404, "<html><body><h1>404 Not Found</h1></body></html>")
            return
        if MODE == "blanket":
            self._send(200, PASSWD + HOME)
            return
        page = None
        if MODE in ("vuln", "magicquotes"):
            for k, v in parse_qsl(parts.query, keep_blank_values=True):
                if k == "page":
                    page = v
        if page is None:
            self._send(200, HOME)
            return
        if MODE == "magicquotes":
            self._send(200, warn(page.replace("\0", "\\0") + ".php"))
            return
        target = page.split("\0", 1)[0]
        content = lookup(target)
        if content is None:
            self._send(200, warn(target))
        else:
            self._send(200, content + HOME)

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        self.rfile.read(length)
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
