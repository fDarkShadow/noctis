#!/usr/bin/env python3
"""PAD CMS photo upload mock (CVE-2025-7065 upload_photo.php, CVE-2025-8120 save_photo.php,
CVE-2025-7063 upload_file.php). Writes nothing.

PAD_MODE: vuln (1.2.1), patched (session check: empty reply), echo (answers the name even without
uploadPermission), other (not PAD CMS, same scripts).
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlparse

from mocklib import serve

MODE = os.environ.get("PAD_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if urlparse(self.path).path != "/panel/index.php":
            return self._send(404, "Not found")
        product = "Some Other CMS" if MODE == "other" else "PAD CMS jest dostępny na licencji"
        self._send(200, '<div id="signupBox"><form name="formLogin" id="formLogin"></form><p>%s</p></div>' % product)

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        u = urlparse(self.path)
        q = {k: v[0] for k, v in parse_qs(u.query).items()}
        if u.path not in ("/panel/upload_photo.php", "/panel/save_photo.php", "/panel/upload_file.php"):
            return self._send(404, "Not found")
        allowed = MODE == "echo" or (MODE != "patched" and q.get("uploadPermission") == "1")
        if not allowed:
            return self._send(200, "")
        warning = "<br />\n<b>Warning</b>:  file_put_contents(): Failed to open stream: No such file or directory<br />\n"
        if u.path == "/panel/upload_file.php":
            m = re.search(rb'name="Filedata"; filename="([^"]*)"', body)
            name = m.group(1).decode() if m else ""
            return self._send(200, warning.replace("file_put_contents()", "move_uploaded_file()") + "fileName=" + name)
        if u.path == "/panel/upload_photo.php":
            return self._send(200, "fileName=%s%s" % (q.get("fileName", ""), warning))
        path = "../files/pl/%s/%s" % (q.get("currentpath", ""), q.get("filename", ""))
        self._send(200, "success=false&message=%s%ssuccess=false&message=pr-" % (path, warning))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
