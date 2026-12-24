#!/usr/bin/env python3
"""WordPress with Apptha Slider Gallery (albid SQLi) and Mac Photo Gallery (macdownload.php).

APPTHA_MODE: vuln | patched | other (WordPress without either plugin) | catchall (any
download returns /etc/passwd) | echo (pages repeat the request without running it).
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("APPTHA_MODE", "patched")
PASSWD = "root:x:0:0:root:/root:/bin/bash\nwww-data:x:33:33::/var/www:/usr/sbin/nologin\n"
HEAD = ('<html><head><link rel="stylesheet" href="/wp-content/plugins/apptha-slider-gallery/'
        'slider/asgall-slider.css" /></head><body><a href="/?page_id=4">Photo Gallery</a>')


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        if MODE == "other":
            if url.path == "/":
                return self._send(200, "<html><body>Just a WordPress blog</body></html>")
            return self._send(404, "Not found")
        if url.path == "/wp-content/plugins/mac-dock-gallery/readme.txt":
            return self._send(200, "=== MAC PHOTO GALLERY ===\nStable tag: 2.8\n", "text/plain")
        if url.path == "/wp-content/plugins/mac-dock-gallery/macdownload.php":
            return self.download(query.get("albid", [""])[0])
        if url.path == "/":
            page = query.get("page_id", [""])[0]
            if page == "4":
                return self.gallery(query)
            return self._send(200, HEAD + "</body></html>")
        return self._send(404, "Not found")

    def download(self, name):
        if MODE == "catchall":
            return self._send(200, PASSWD, "application/octet-stream")
        if MODE != "vuln" and len(name.split(".")) != 2:
            return self._send(200, "No direct access")
        if re.fullmatch(r"(\.\./){3,}etc/passwd", name):
            return self._send(200, "<b>Warning</b>: headers sent<br />\n" + PASSWD)
        return self._send(200, "<b>Warning</b>: readfile(): failed to open stream")

    def gallery(self, query):
        albid = query.get("albid", [""])[0]
        if MODE == "echo":
            return self._send(200, HEAD + f"<a href='{self.path}'>{albid}</a></body></html>")
        row = re.match(
            r"-1 UNION SELECT 0,2,3,4,5,CONCAT\(0x([0-9a-f]+),(\d+)\*(\d+)\),"
            r"7,8,9,10,11,12,13,14 FROM DUAL-- -$", albid)
        if "pid" in query and row and MODE in ("vuln", "catchall"):
            name = bytes.fromhex(row[1]).decode() + str(int(row[2]) * int(row[3]))
            return self._send(200, HEAD + f'<div id="showSinglephoto">{name} > Photos 0</div></body></html>')
        return self._send(200, HEAD + "<script> gotoalbpage('/?page_id=4'); </script></body></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
