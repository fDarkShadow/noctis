#!/usr/bin/env python3
# Mock for the Joomla Shadowbox plugin (<= 3.0.3) local file inclusion in
# plugins/system/shadowbox/min/index.php: the "play" parameter names a file
# that is appended to the JavaScript bundle the script builds, "../" sequences
# plus a %00 (PHP < 5.3.4) cut the fixed suffix off, so any file the web server
# user can read ends up in the bundle that starts with the Shadowbox.js code.
#
# SHADOWBOX_MODE
#   vuln    : the file named by play is appended to the bundle.
#   patched : play is ignored, the bundle never carries a file.
#   blanket : a tarpit that appends /etc/passwd to every bundle — the feed's
#             absent-file control must keep it from being reported.
#   honeypot: appends a fake /etc/passwd for any play ENDING in etc/passwd.
# SHADOWBOX_OS
#   linux (default) : /etc/passwd exists.
#   windows         : only c:/windows/win.ini exists.
#   windows-bootini : only c:/boot.ini exists.
# SHADOWBOX_DIR
#   Joomla folder, default ""; every other path answers 404.
import os
import posixpath
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("SHADOWBOX_MODE", "patched")
OS = os.environ.get("SHADOWBOX_OS", "linux")
DIR = os.environ.get("SHADOWBOX_DIR", "")
SCRIPT = DIR + "/plugins/system/shadowbox/min/index.php"
SCRIPT_DIR = ("c:/inetpub/wwwroot" if OS.startswith("windows") else "/var/www/html") + DIR + "/plugins/system/shadowbox/min"

BUNDLE = "/*! Shadowbox.js - a media viewer application (mock bundle) */\nvar Shadowbox={version:\"3.0.3\"};\n"

PASSWD = (
    "root:x:0:0:root:/root:/bin/bash\n"
    "daemon:x:1:1:daemon:/usr/sbin:/bin/sh\n"
    "www-data:x:33:33:www-data:/var/www:/bin/sh\n"
    "nobody:x:65534:65534:nobody:/nonexistent:/bin/sh\n"
)
WIN_INI = "; for 16-bit app support\r\n[fonts]\r\n[extensions]\r\n[mci extensions]\r\n[files]\r\n[Mail]\r\nMAPI=1\r\n"
BOOT_INI = (
    "[boot loader]\r\ntimeout=30\r\n"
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


def lookup(path):
    """Resolve play the way the include does: the value is followed by a fixed
    suffix, which a NUL byte truncates."""
    if "\x00" in path:
        path = path.split("\x00", 1)[0]
    else:
        return None
    p = path.replace("\\", "/")
    if OS.startswith("windows"):
        low = p.lower()
        if low.startswith("c:"):
            full = low[2:]
        elif low.startswith("/"):
            full = low
        else:
            full = SCRIPT_DIR[2:].lower() + "/" + low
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
        parts = urlsplit(self.path)
        if parts.path != SCRIPT:
            self._send(404, "<html><body><h1>404 Not Found</h1></body></html>")
            return
        q = dict(parse_qsl(parts.query, keep_blank_values=True))
        play = q.get("play", "")
        js = "application/x-javascript"
        if MODE == "blanket":
            self._send(200, BUNDLE + PASSWD, js)
        elif MODE == "honeypot":
            if play.split("\x00", 1)[0].replace("\\", "/").endswith("etc/passwd"):
                self._send(200, BUNDLE + PASSWD, js)
            else:
                self._send(200, BUNDLE, js)
        elif MODE == "vuln":
            content = lookup(play)
            self._send(200, BUNDLE + (content or ""), js)
        else:
            self._send(200, BUNDLE, js)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
