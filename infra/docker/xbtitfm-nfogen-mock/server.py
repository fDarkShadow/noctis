#!/usr/bin/env python3
"""xbtitFM nfo/nfogen.php CVE-2024-58312: vuln (text), vuln_image, patched, patched_image,
catchall (passwd everywhere), noise_image (new image each time), other (not xbtit)."""
import os
import itertools
import posixpath
from urllib.parse import parse_qs, urlparse
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("XBTITFM_MODE", "patched")
PASSWD = "root:x:0:0:root:/root:/bin/bash\nwww-data:x:33:33::/var/www:/usr/sbin/nologin\n"
FILES = {"etc/passwd": PASSWD, "etc/group": "root:x:0:\nwww-data:x:33:\n"}
HOME = '<html><body>[ <u>xbtit 2.5.4 By</u>: <a href="http://www.btiteam.org/">Btiteam</a> ]</body></html>'
COUNT = itertools.count()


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
        url = urlparse(self.path)
        if MODE == "catchall":
            return self._send(200, HOME + PASSWD)
        if url.path == "/index.php":
            return self._send(200, "<html><body>Welcome</body></html>" if MODE == "other" else HOME)
        if url.path != "/nfo/nfogen.php":
            return self._send(404, "Not found")
        if MODE == "noise_image":
            return self._send(200, b"\x89PNG\r\n\x1a\n%d" % next(COUNT), "image/png")
        name = parse_qs(url.query).get("nfo", [""])[0]
        if MODE.startswith("patched"):
            name = posixpath.basename(name)
        content = FILES.get(name.lstrip("./"))
        if MODE.endswith("image"):
            return self._send(200, b"\x89PNG\r\n\x1a\n" + (content or "").encode("utf-16"), "image/png")
        if content is None:
            return self._send(200, "<b>Warning</b>: file() failed to open stream in nfogen.php")
        self._send(200, content, "text/plain")

if __name__ == "__main__":
    serve(Handler, HTTPServer)
