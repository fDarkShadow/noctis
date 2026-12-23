#!/usr/bin/env python3
"""Mock for CVE-2026-154382 (Monibuca), -73689 (ICTBroadcast), -67136 (BigFix Remote Control) and
-144191 (FILEman). APP picks the product, MODE vuln|patched, VARIANT picks a trap."""
import hashlib
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

VULN = os.environ.get("LOT274_MODE", "patched") == "vuln"
APP = os.environ.get("LOT274_APP", "monibuca")
VARIANT = os.environ.get("LOT274_VARIANT", "")
PASSWD = "root:x:0:0:root:/root:/bin/bash\\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", headers=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        getattr(self, "app_" + APP)(url.path, parse_qs(url.query))

    def app_monibuca(self, path, q):
        js = "application/json"
        if VARIANT == "catchall":
            return self._send(200, '{"code":0,"message":"","data":[{"name":"current.log"}]} "data":"' + PASSWD + '"', js)
        if path == "/logrotate/api/list":
            return self._send(200, '{"code":0,"message":"","data":[{"name":"current.log","size":"2457"}]}', js)
        if path.startswith("/logrotate/api/get/"):
            name = unquote(path[len("/logrotate/api/get/"):])
            if VULN and name.endswith("/etc/passwd") and VARIANT != "windows":
                return self._send(200, '{"code":0,"message":"","data":"' + PASSWD + '"}', js)
            if VULN and VARIANT == "windows" and name.endswith("/windows/win.ini"):
                return self._send(200, '{"code":0,"message":"","data":"; for 16-bit app support\\r\\n[fonts]\\r\\n"}', js)
            return self._send(500, '{"code":2,"message":"open logs/x: no such file or directory","details":[]}', js)
        self._send(404, "404 page not found", "text/plain")

    def app_ictbroadcast(self, path, q):
        cookie = [("Set-Cookie", "BROADCAST=d98826d31f6917111691a0936de80946; path=/")]
        if path == "/login.php":
            return self._send(200, "<html><head><title>ICT Broadcast[User :: Login]</title></head></html>", headers=cookie)
        if path != "/response.php":
            return self._send(404, "Not found")
        get = lambda k: q.get(k, [""])[0].strip()
        sid, action, kind = get("sid"), get("action"), get("type")
        if VARIANT == "slow":
            time.sleep(4)
        good = get("hash") == hashlib.md5(("ict" + action + kind + sid).encode()).hexdigest()
        # A fixed release no longer accepts the forged checksum.
        m = re.search(r"WHERE SLEEP\((\d)\)", sid)
        if VULN and good and action == "delivery" and m:
            time.sleep(int(m.group(1)))
        self._send(200, "Failed", headers=cookie)

    def app_bigfix(self, path, q):
        if path != "/trc/":
            return self._send(404, "Not found")
        if VARIANT == "other":
            return self._send(200, '<title>Portal</title><script>var s_about_version="1.0.0.1";</script>')
        version = "10.1.0.0630" if VULN else "10.1.0.0631"
        self._send(200, "<html><head><title>BigFix Remote Control - Log on</title></head><body>"
                        '<form action="/trc/logon.do" method="post"></form>'
                        f'<script>var s_about_version="{version}";</script></body></html>')

    def app_fileman(self, path, q):
        if path != "/administrator/components/com_fileman/fileman.xml":
            return self._send(404, "Not found")
        version = "6.1.4" if VULN else "6.1.5"
        author = "Somebody Else" if VARIANT == "other" else "Joomlatools"
        self._send(200, '<?xml version="1.0" encoding="utf-8"?>\n<extension type="component" version="4.0" method="upgrade">\n'
                        f"<name>com_fileman</name>\n<author>{author}</author>\n<version>{version}</version>\n</extension>\n",
                   "application/xml")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
