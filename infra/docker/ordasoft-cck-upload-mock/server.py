#!/usr/bin/env python3
"""OrdaSoft Joomla CCK front-end uploader mock (CVE-2026-102427).

CCK_MODE=vuln      the uploader keeps the sender's extension and a .php file is "executed";
                   like the real component it answers 500 after the file is saved
CCK_MODE=noexec    the file is saved but served as text
CCK_MODE=patched   the extension allow-list rejects .php
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("CCK_MODE", "patched")
VERSION = os.environ.get("CCK_VERSION", "8.3.15")
FILES = {}
MANIFEST = f"""<?xml version="1.0" encoding="utf-8"?>
<extension type="component" version="3.0" method="upgrade">
    <name>COM_OS_CCK</name>
    <authorUrl>http://www.ordasoft.com</authorUrl>
    <version>{VERSION}</version>
</extension>
"""


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        data = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path == "/administrator/components/com_os_cck/os_cck.xml":
            return self._send(200, MANIFEST, "application/xml")
        prefix = "/images/com_os_cck0/original/"
        if self.path.startswith(prefix):
            name = self.path[len(prefix):]
            if name in FILES:
                src = FILES[name]
                m = re.search(rb"echo 'NOCTIS-'\.\((\d+)\*(\d+)\)\.'-END'", src)
                if MODE == "vuln" and name.endswith(".php") and m:
                    out = src.split(b"<?php")[0] + b"NOCTIS-%d-END" % (int(m[1]) * int(m[2]))
                    if b"@unlink(__FILE__)" in src:
                        del FILES[name]
                    return self._send(200, out)
                return self._send(200, src, "image/gif")
        self._send(404, "Not found")

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        if self.path != "/index.php?option=com_os_cck&task=getContent&format=raw":
            return self._send(404, "Not found")
        m = re.search(rb'name="qqfile"; filename="([a-z0-9]+\.[a-z]+)"\r\n[^\r]*\r\n\r\n(.*)\r\n--', body, re.S)
        if not m:
            return self._send(200, '{"success":false,"message":"No files are found!"}')
        name, content = m[1].decode(), m[2]
        if MODE == "patched" and name.rsplit(".", 1)[1] not in ("jpg", "jpeg", "png", "gif", "webp"):
            return self._send(200, '{"success":false,"message":"Invalid extension, allowed: jpg, jpeg, png, gif, webp"}')
        FILES[name] = content
        print("upload", name, flush=True)
        self._send(500, "<title>Error: 0</title>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
