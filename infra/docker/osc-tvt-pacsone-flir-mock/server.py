#!/usr/bin/env python3
"""osCommerce installer (CVE-2018-25114), TVT NVMS-9000 password (CVE-2018-25126), PacsOne nocache.php
(CVE-2018-25124), FLIR Brickstream 3D+ export (CVE-2018-25137) and FLIR traffic camera video (CVE-2018-25141).
LOT_MODE: vuln, patched, catchall (every address or password is answered like the vulnerable one), fields
(Brickstream export with account fields), cgifields
(account fields on the .cgi address only, as a Brickstream 2300), stream (camera with the video stream only) or echo."""
import base64
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("LOT_MODE", "patched")
VULN = MODE in ("vuln", "catchall", "fields", "stream", "cgifields")
SECRET = "{12213BD1-69C7-4862-843D-260500D1DA40}"
PASSWD = "root:x:0:0:root:/root:/bin/sh\n"
INSTALLER = ('<html><head><title>osCommerce, Open Source E-Commerce Solutions</title></head><body>'
             '<form name="install" id="installForm" action="install.php?step=2" method="post">'
             '<input type="text" name="DB_SERVER" value="localhost" /></form></body></html>')
JPEG = b"\xff\xd8\xff\xe0\x00\x10JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00" + b"\x00" * 200 + b"\xff\xd9"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8", headers=()):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for name, value in headers:
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        path, query = url.path, parse_qs(url.query)
        if MODE == "echo":
            return self._send(200, "<html><title>osCommerce FLIR TrafiSense PacsOne</title>" + unquote(self.path) + "</html>")
        if path == "/":
            return self._send(200, "<html><title>FLIR TrafiSense</title>Traffic detector</html>")
        if path == "/catalog/install/install.php" and VULN:
            return self._send(200, INSTALLER)
        if path.startswith("/catalog/install/") and MODE == "catchall":
            return self._send(200, INSTALLER)
        if path == "/pacsone/logicalExpression.js":
            return self._send(200, "// logicalExpression.js\n// CopyRight (c) 2003-2012 RainbowFish Software\n",
                              "application/javascript")
        if path == "/pacsone/nocache.php":
            if not VULN:
                return self._send(200, "Unauthorized session!")
            wanted = unquote(query.get("path", [""])[0])
            if MODE == "catchall" or wanted.endswith("etc/passwd"):
                return self._send(200, PASSWD, "image/gif")
            return self._send(200, "", "image/gif")
        if MODE == "cgifields":
            if path == "/getConfigExportFile.cgi":
                return self._send(200, "AVI_USER_ID=1\nAVI_USER_PASSWORD=mock\n", "text/plain")
            return self._send(404, "Not found")
        export = path in ("/restapi/system/ExportConfig", "/getConfigExportFile.cgi")
        if export or (MODE == "catchall" and (path.startswith("/restapi/system/") or path.endswith(".cgi"))):
            if not VULN:
                return self._send(401, "Unauthorized")
            body = "AVI_USER_ID=1\nAVI_USER_PASSWORD=mock\n" if MODE == "fields" else "mock-settings"
            return self._send(200, body, "application/octet-stream",
                              [("Content-Disposition", 'attachment; filename="config.ini"')])
        if path == "/snapshot.jpg" and MODE != "stream" or (MODE == "catchall" and path.endswith(".jpg")):
            return self._send(200, JPEG, "image/jpeg") if VULN else self._send(401, "Unauthorized")
        if path == "/live.mjpeg":
            if not VULN:
                return self._send(401, "Unauthorized")
            self.send_response(200)
            self.send_header("Content-Type", "multipart/x-mixed-replace; boundary=frame")
            self.end_headers()
            self.wfile.write(b"--frame\r\nContent-Type: image/jpeg\r\n\r\n" + JPEG + b"\r\n")
            return
        self._send(404, "Not found")

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length", 0)))
        if MODE == "echo":
            return self._send(200, "<html>" + self.headers.get("Authorization", "") + "</html>")
        if urlsplit(self.path).path != "/doLogin":
            return self._send(404, "Not found")
        kind, _, value = self.headers.get("Authorization", "").partition(" ")
        try:
            user, _, password = base64.b64decode(value).decode().partition(":")
        except ValueError:
            user, password = "", ""
        if MODE == "catchall" or (VULN and kind == "Basic" and user == "admin" and password == SECRET):
            return self._send(200, '<?xml version="1.0" encoding="UTF-8"?><response version="1.0"><status>success</status>'
                                   '<content><userId>{0}</userId><adminName>admin</adminName></content></response>',
                              "text/xml")
        self._send(200, '<?xml version="1.0" encoding="UTF-8"?><response version="1.0"><status>fail</status></response>',
                   "text/xml")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
