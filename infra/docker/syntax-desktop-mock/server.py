#!/usr/bin/env python3
# Mock for Syntax Desktop <= 2.7 admin/modules/aa/preview.php synTarget
# directory traversal / local file inclusion (CVE-2009-0448).
#
# The real 2.7 admin/modules/aa/preview.php does, without any login check:
#     $target=$_GET["synTarget"];
#     ob_start();
#       include("../../../$target");
#     $contents=ob_get_contents();
#     ob_end_clean();
#     ... (POST fields substituted into preview="..." tags) ...
#     echo $contents;
# so synTarget=../../../../../../../../../etc/passwd prints /etc/passwd as is.
# Nothing is appended to the path, so no NUL byte is needed; on PHP >= 5.3.4 a
# NUL byte (%00) in the path makes include() fail with a warning.
# 2.9 comments the include line out: the page answers 200 with an empty body.
#
# SD_MODE
#   vuln    : 2.7 — synTarget resolved from admin/modules/aa/ and included.
#   patched : 2.9 — empty 200 for every synTarget.
#   blanket : a tarpit printing /etc/passwd + win.ini for every synTarget —
#             the feed's absent-file control must keep it unreported.
# SD_OS
#   linux (default) | windows (win.ini) | windows-bootini (boot.ini only)
# SD_DIR
#   install path, default "/syntax"; every other path answers 404.
import os
import posixpath
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("SD_MODE", "patched")
OS = os.environ.get("SD_OS", "linux")
DIR = os.environ.get("SD_DIR", "/syntax")
WEBROOT = "/var/www" + DIR if OS == "linux" else "/inetpub/wwwroot" + DIR

# Benign canned system files (no real secret; root's field is the shadow "x").
PASSWD = (
    "root:x:0:0:root:/root:/bin/bash\n"
    "daemon:x:1:1:daemon:/usr/sbin:/bin/sh\n"
    "www-data:x:33:33:www-data:/var/www:/bin/sh\n"
)
WININI = "; for 16-bit app support\r\n[fonts]\r\n[extensions]\r\n[mci extensions]\r\n[files]\r\n[Mail]\r\nMAPI=1\r\n"
BOOTINI = (
    "[boot loader]\r\ntimeout=30\r\ndefault=multi(0)disk(0)rdisk(0)partition(1)\\WINDOWS\r\n"
    "[operating systems]\r\nmulti(0)disk(0)rdisk(0)partition(1)\\WINDOWS=\"Microsoft Windows XP Professional\" /fastdetect\r\n"
)
if OS == "linux":
    FILES = {"/etc/passwd": PASSWD}
elif OS == "windows":
    FILES = {"/windows/win.ini": WININI, "/boot.ini": BOOTINI}
else:  # windows-bootini: Windows 2000 / XP-era layout without windows/win.ini
    FILES = {"/boot.ini": BOOTINI}

INDEX = (
    "<html><head><title>Home</title>"
    '<meta name="generator" content="Syntax Desktop" /></head>'
    "<body><h1>Welcome</h1></body></html>"
)


def include(target):
    """Output of preview.php for this synTarget."""
    if MODE == "blanket":
        return PASSWD + WININI
    if MODE != "vuln":
        return ""
    rel = "../../../" + target
    if "\x00" not in target:
        p = posixpath.normpath(WEBROOT + "/admin/modules/aa/" + rel)
        content = FILES.get(p.lower() if OS != "linux" else p)
        if content is not None:
            return content
    # display_errors=On: include() warns and the page stays otherwise empty.
    shown = rel.replace("\x00", "")
    return (
        "<br />\n<b>Warning</b>:  include(" + shown + ") [<a href='function.include'>function.include</a>]: "
        "failed to open stream: No such file or directory in <b>" + WEBROOT
        + "/admin/modules/aa/preview.php</b> on line <b>43</b><br />\n"
    )


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("X-Powered-By", "PHP/5.2.6")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlsplit(self.path)
        if u.path == DIR + "/admin/modules/aa/preview.php":
            q = dict(parse_qsl(u.query, keep_blank_values=True))
            self._send(200, include(q.get("synTarget", "")))
        elif u.path in (DIR + "/", DIR + "/index.php", DIR or "/"):
            self._send(200, INDEX)
        else:
            self._send(404, "<h1>Not Found</h1>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
