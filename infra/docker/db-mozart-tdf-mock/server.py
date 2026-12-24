#!/usr/bin/env python3
# Mock of the Mozart FM transmitter scripts under /var/tdf (nothing is executed: pauses and callbacks are emulated).
# MODE: vuln | patched (login required) | echo (another product that echoes every request) | shop (FM kit shop) | noread (files not served back)
import os
import re
import time
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from mocklib import serve

MODE = os.environ.get("MOZART_TDF_MODE", "patched")
PREFIX = os.environ.get("MOZART_TDF_PREFIX", "/var/tdf/")
SETTINGS, PATCH = {}, {}
FRONT = "<html><head><title>FM TRANSMITTER</title></head><body>Main Page</body></html>"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        body = body if isinstance(body, bytes) else body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urllib.parse.urlsplit(self.path)
        if MODE == "echo":
            return self._send(200, "<html><title>Router</title>You asked for " + urllib.parse.unquote(self.path))
        if url.path == "/":
            if MODE == "patched" and os.environ.get("MOZART_TDF_GATEWAY"):
                return self._send(401, "<html><title>Sign in</title></html>")
            if MODE == "shop":
                return self._send(200, "<html><title>Low power FM Transmitter kits - shop</title></html>")
            return self._send(200, FRONT)
        for base, store in (("/patch/", PATCH),):
            if url.path.startswith(base) and url.path[len(base):] in store and MODE != "noread":
                return self._send(200, store[url.path[len(base):]], "text/plain")
        if not url.path.startswith(PREFIX):
            return self._send(404, "Not found")
        page = url.path[len(PREFIX):]
        query = urllib.parse.parse_qs(url.query)
        if page in ("start_upgrade.php", "upgrade_contents.php"):
            return self._send(500, "device state changed")
        if MODE == "patched":
            return self._send(401, "Login required")
        if page == "download_setting.php" and MODE != "noread":
            name = query.get("filename", [""])[0] + ".tgz"
            if name in SETTINGS:
                return self._send(200, SETTINGS[name], "application/octet-stream")
        if page == "restore_settings.php":
            time.sleep(1)
            name = query.get("name", [""])[0]
            if not name.split(";")[0].startswith("noctis"):
                return self._send(500, "existing archive restored")
            m = re.search(r";sleep (\d+)", name)
            if m:
                time.sleep(min(int(m[1]), 15))
            m = re.search(r";wget -q -O /dev/null '([^']+)'", name)
            if m:
                try:
                    urllib.request.urlopen(m[1], timeout=5).read()
                except OSError:
                    pass
            return self._send(200, "")
        self._send(404, "Not found")

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        if MODE == "echo":
            return self._send(200, b"<html><title>Router</title>" + body)
        store = {"status_contents.php": SETTINGS, "patch_contents.php": PATCH}
        files = store.get(self.path[len(PREFIX):]) if self.path.startswith(PREFIX) else None
        if files is None:
            return self._send(404, "Not found")
        if MODE == "patched":
            return self._send(401, "Login required")
        if self.headers.get("Content-Type", "").startswith("application/x-www-form-urlencoded"):
            form = urllib.parse.parse_qs(body.decode())
            for key, suffix in (("deletehidden", ".tgz"), ("deletepatch", "")):
                if key in form:
                    files.pop(form[key][0] + suffix, None)
            return self._send(200, "")
        m = re.search(rb'name="file"; filename="([^"/\\]+)"\r\n[^\r]*\r\n\r\n(.*?)\r\n--', body, re.S)
        if not m or b'name="fileupload"' not in body:
            return self._send(400, "No file")
        files.setdefault(m[1].decode(), m[2])
        if files is SETTINGS:
            return self._send(200, "")
        self._send(200, "Return Code: 0<br />Upload: %s<br />Size: %d Kb" % (m[1].decode(), len(m[2]) // 1024))


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)  # HTTP:80 + HTTPS:443
