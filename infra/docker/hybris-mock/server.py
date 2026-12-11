#!/usr/bin/env python3
# Mock for CVE-2014-8871 — hybris Commerce /medias/ directory traversal.
#
# /medias/?context=<base64> carries "tenant|folder|id|mime|path|"; up to hybris
# 5.3 the path field is joined to the media root with no check.
#
# HYBRIS_MODE
#   vuln    : "../" in the path field reads any existing file; missing -> 404.
#   patched : the path must stay inside the media root; a traversal gives 404.
#   blanket : returns /etc/passwd for every /medias/ request (control must catch it).
# HYBRIS_OS
#   linux (default) : /etc/passwd exists.   windows : only c:/windows/win.ini.
import base64
import binascii
import os
import posixpath
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("HYBRIS_MODE", "patched")
OS = os.environ.get("HYBRIS_OS", "linux")
ROOT = "/opt/hybris/data/media/sys_master"

PASSWD = "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\nhybris:x:1000:1000::/opt/hybris:/bin/bash\n"
WIN_INI = "; for 16-bit app support\r\n[fonts]\r\n[extensions]\r\n[files]\r\n"
FILES = {"/windows/win.ini": WIN_INI} if OS == "windows" else {"/etc/passwd": PASSWD}
FILES[ROOT + "/root/12345"] = "media content\n"
NOT_FOUND = "<html><body><h1>404 Not Found</h1></body></html>"


class Handler(BaseHTTPRequestHandler):
    server_version = "Apache-Coyote/1.1"
    sys_version = ""

    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parts = urlsplit(self.path)
        if not parts.path.startswith("/medias"):
            self._send(404, NOT_FOUND, "text/html")
            return
        if MODE == "blanket":
            self._send(200, PASSWD)
            return
        ctx = parse_qs(parts.query).get("context", [""])[0]
        try:
            fields = base64.b64decode(ctx, validate=True).decode("latin-1").split("|")
        except (binascii.Error, ValueError):
            self._send(404, NOT_FOUND, "text/html")
            return
        if len(fields) < 5:
            self._send(404, NOT_FOUND, "text/html")
            return
        target = posixpath.normpath(ROOT + "/" + fields[4].lstrip("/"))
        if MODE != "vuln" and not target.startswith(ROOT + "/"):
            content = None
        else:
            content = FILES.get(target)
        if content is None:
            self._send(404, NOT_FOUND, "text/html")
        else:
            self._send(200, content)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
