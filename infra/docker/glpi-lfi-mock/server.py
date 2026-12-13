#!/usr/bin/env python3
# Mock for GLPI <= 0.83.7 ajax/common.tabs.php itemtype local file inclusion
# (the itemtype value is used as is to build an include path; "../" and a NUL
# byte cut it down to any file the web server user can read).
#
# GLPI_MODE
#   vuln    : include of the raw itemtype value up to the NUL byte.
#   patched : itemtype is validated, nothing is included (empty 200).
#   blanket : a tarpit that prints /etc/passwd on every request.
#   honeypot: serves a fake /etc/passwd for any value ENDING in etc/passwd.
# GLPI_OS: linux (default) | windows | windows-bootini
# GLPI_DIR: path of the GLPI folder, default "/glpi"; other paths answer 404.
import os
import posixpath
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("GLPI_MODE", "patched")
OS = os.environ.get("GLPI_OS", "linux")
DIR = os.environ.get("GLPI_DIR", "/glpi")
SCRIPT = DIR + "/ajax/common.tabs.php"
if OS.startswith("windows"):
    SCRIPT_DIR = "c:/inetpub/wwwroot" + DIR + "/ajax"
else:
    SCRIPT_DIR = "/var/www/html" + DIR + "/ajax"

PASSWD = (
    "root:x:0:0:root:/root:/bin/bash\n"
    "daemon:x:1:1:daemon:/usr/sbin:/bin/sh\n"
    "www-data:x:33:33:www-data:/var/www:/bin/sh\n"
)
WIN_INI = "; for 16-bit app support\r\n[fonts]\r\n[extensions]\r\n[mci extensions]\r\n"
BOOT_INI = (
    "[boot loader]\r\ntimeout=30\r\n"
    "default=multi(0)disk(0)rdisk(0)partition(1)\\WINDOWS\r\n"
    "[operating systems]\r\n"
)
if OS == "windows":
    FILES = {"c:/windows/win.ini": WIN_INI}
elif OS == "windows-bootini":
    FILES = {"c:/boot.ini": BOOT_INI}
else:
    FILES = {"/etc/passwd": PASSWD}


def lookup(path):
    p = path.replace("\\", "/")
    if OS.startswith("windows"):
        low = p.lower()
        full = low if low.startswith("/") else SCRIPT_DIR[2:].lower() + "/" + low
        return FILES.get("c:" + posixpath.normpath("/" + full.lstrip("/")))
    if not p.startswith("/"):
        p = SCRIPT_DIR + "/" + p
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
        self._send(404, "<html><body><h1>404 Not Found</h1></body></html>")

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        raw = self.rfile.read(length).decode("latin-1")
        if urlsplit(self.path).path != SCRIPT:
            self._send(404, "<html><body><h1>404 Not Found</h1></body></html>")
            return
        itemtype = ""
        for k, v in parse_qsl(raw, keep_blank_values=True):
            if k == "itemtype":
                itemtype = v
        if MODE == "blanket":
            self._send(200, PASSWD)
            return
        if MODE == "honeypot":
            cut = itemtype.split("\x00")[0].replace("\\", "/")
            self._send(200, PASSWD if cut.endswith("etc/passwd") else "")
            return
        if MODE != "vuln":
            self._send(200, "")
            return
        path = itemtype.split("\x00")[0]
        content = lookup(path)
        if content is None:
            self._send(200, "<br /><b>Warning</b>: include(%s): failed to open stream: "
                       "No such file or directory in <b>%s/common.tabs.php</b> on line <b>40</b><br />\n"
                       % (path, SCRIPT_DIR))
        else:
            self._send(200, content)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
