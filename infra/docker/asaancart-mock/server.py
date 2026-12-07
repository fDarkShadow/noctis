#!/usr/bin/env python3
# Mock for CVE-2012-5331 / CVE-2012-5330 — asaanCart 0.9 libs/smarty_ajax/index.php.
#
# The real script does, for f=update_intro,
#     header('Content-Type: text/html; charset=windows-1251');
#     $t->display('introduction/' . $_GET['page'] . '.tpl');
# so "../" sequences (relative to the templates directory) make Smarty compile
# and print any readable file; on PHP < 5.3.4 a "%00" cuts the ".tpl" suffix.
# A missing template gives Smarty's "unable to read resource" warning with the
# page value echoed unescaped.
#
# ASAAN_MODE
#   vuln    : as above.
#   patched : page restricted to a fixed template list, value escaped.
#   blanket : a tarpit printing /etc/passwd on every request.
#   honeypot: fake /etc/passwd for any page ENDING in etc/passwd.
#   reflector: echoes the query string unescaped on every path (XSS control).
# ASAAN_OS : linux (default) | windows | windows-bootini
# ASAAN_DIR: install directory, default "/asaancart" (other paths answer 404).
import html
import os
import posixpath
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("ASAAN_MODE", "patched")
OS = os.environ.get("ASAAN_OS", "linux")
DIR = os.environ.get("ASAAN_DIR", "/asaancart")
SCRIPT = DIR + "/libs/smarty_ajax/index.php"
TPL_DIR = ("c:/inetpub/wwwroot" if OS.startswith("windows") else "/var/www/html") + DIR + "/templates"

PASSWD = (
    "root:x:0:0:root:/root:/bin/bash\n"
    "daemon:x:1:1:daemon:/usr/sbin:/bin/sh\n"
    "www-data:x:33:33:www-data:/var/www:/bin/sh\n"
    "nobody:x:65534:65534:nobody:/nonexistent:/bin/sh\n"
)
WIN_INI = "; for 16-bit app support\r\n[fonts]\r\n[extensions]\r\n[mci extensions]\r\n[files]\r\n[Mail]\r\nMAPI=1\r\n"
BOOT_INI = (
    "[boot loader]\r\ntimeout=30\r\n"
    "default=multi(0)disk(0)rdisk(0)partition(1)\\WINDOWS\r\n[operating systems]\r\n"
    "multi(0)disk(0)rdisk(0)partition(1)\\WINDOWS=\"Windows Server 2003\" /fastdetect\r\n"
)
if OS == "windows":
    FILES = {"c:/windows/win.ini": WIN_INI}
elif OS == "windows-bootini":
    FILES = {"c:/boot.ini": BOOT_INI}
else:
    FILES = {"/etc/passwd": PASSWD}
TEMPLATES = {"introduction/welcome"}


def resolve(page):
    """Smarty display('introduction/' . page . '.tpl') with the PHP < 5.3.4 NUL cut."""
    path = "introduction/" + page + ".tpl"
    path = path.split("\0", 1)[0].replace("\\", "/")
    if OS.startswith("windows"):
        # drive-less normalisation: ".." never climbs above the drive root
        full = "c:" + posixpath.normpath("/" + (TPL_DIR[2:] + "/" + path).lstrip("/")).lower()
    else:
        full = posixpath.normpath("/" + (TPL_DIR + "/" + path).lstrip("/"))
    return FILES.get(full)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=windows-1251"):
        if isinstance(body, str):
            body = body.encode("latin-1", "replace")
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parts = urlsplit(self.path)
        if MODE == "reflector":
            self._send(200, "<html><body>Not found: %s</body></html>" % unquote(self.path))
            return
        if parts.path != SCRIPT:
            self._send(404, "<html><body><h1>404 Not Found</h1></body></html>")
            return
        q = dict(parse_qsl(parts.query, keep_blank_values=True))
        page = q.get("page", "")
        if MODE == "blanket":
            self._send(200, PASSWD)
            return
        if MODE == "honeypot":
            self._send(200, PASSWD if page.split("\0", 1)[0].replace("\\", "/").endswith("etc/passwd") else "")
            return
        if q.get("f") != "update_intro":
            self._send(200, "")
            return
        if MODE != "vuln":
            if page in ("welcome",):
                self._send(200, "<p>Welcome</p>")
            else:
                self._send(200, "<p>Unknown introduction %s</p>" % html.escape(page))
            return
        content = resolve(page)
        if content is not None:
            self._send(200, content)
        else:
            self._send(200, (
                "<br />\n<b>Warning</b>:  Smarty error: unable to read resource: "
                "\"introduction/%s.tpl\" in <b>%s/libs/Smarty.class.php</b> on line <b>1093</b><br />\n"
                % (page, "/var/www/html" + DIR)))

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length", 0)))
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
