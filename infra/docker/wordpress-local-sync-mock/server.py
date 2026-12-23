#!/usr/bin/env python3
"""WordPress with the WP Duplicate (local-sync) plugin.

LS_MODE    vuln (secret compared loosely) | patched (compared strictly)
LS_STATE   "production" (default, plugin configured) | "unconfigured" | "catchall" (every POST gets a passwd file)
LS_OS      "unix" (default) | "windows" | "restricted" (the read fails, open_basedir), for get_file_data
LS_VERSION version announced by README.txt (default 1.1.11 / 1.1.12)
LS_PREFIX  directory WordPress lives under (default "")
"""
import base64
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

VULN = os.environ.get("LS_MODE", "patched") == "vuln"
CONFIGURED = os.environ.get("LS_STATE", "production") == "production"
VERSION = os.environ.get("LS_VERSION", "1.1.11" if VULN else "1.1.12")
PREFIX = os.environ.get("LS_PREFIX", "")
SECRET = "6b2b5c2b2bdf6"
CATCHALL = os.environ.get("LS_STATE", "") == "catchall"
WINDOWS = os.environ.get("LS_OS", "unix") == "windows"
PASSWD = b"root:x:0:0:root:/root:/bin/bash\n"
WIN_INI = b"; for 16-bit app support\r\n[fonts]\r\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _marked(self, msg):
        self._send(200, "<LOCAL_SYNC_START>%s<LOCAL_SYNC_END>" % json.dumps(msg, separators=(",", ":")))

    def _file(self, content):
        self._marked({"success": True, "total_file_size": len(content), "file_data": content.hex()})

    def do_GET(self):
        if self.path == PREFIX + "/wp-content/plugins/local-sync/README.txt":
            self._send(200, "=== WP Duplicate - WordPress Migration Plugin ===\nContributors: localsync, "
                            "dark-prince\nStable tag: %s\n" % VERSION, "text/plain")
        elif self.path == PREFIX + "/":
            self._send(200, "<html><body>Welcome</body></html>")
        else:
            self._send(404, "Not found")

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        if self.path != PREFIX + "/":
            self._send(404, "Not found")
            return
        try:
            data = json.loads(base64.b64decode(raw))
            assert data["is_local_sync"]
        except Exception:
            self._send(200, "<html><body>Welcome</body></html>")
            return
        if CATCHALL:
            self._file(PASSWD)
            return
        if not CONFIGURED:
            self._marked({"error": True, "msg": "Local Sync not set up yet"})
            return
        key = data.get("prod_key_random_id")
        if not (key == SECRET or (VULN and key is True)):
            self._marked({"error": "Unauthorized live site request, prod id is not valid, reset the site and "
                                   "try again."})
            return
        if data.get("action") == "get_file_data":
            name = str(data.get("file_name", ""))
            wanted = "windows/win.ini" if WINDOWS else "etc/passwd"
            if os.environ.get("LS_OS") != "restricted" and name.startswith("../") and name.endswith("/" + wanted):
                self._file(WIN_INI if WINDOWS else PASSWD)
            else:
                self._send(500, "")
            return
        self._send(200, '{"success":true,"message":"Post call ends, probably handled nothing"}')


if __name__ == "__main__":
    serve(Handler, HTTPServer)
