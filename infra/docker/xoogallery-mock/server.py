#!/usr/bin/env python3
"""XooGallery mock. MOCK_MODE: vuln | patched | reflect (echoes input) | other (another site)."""
import html
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("MOCK_MODE", "patched")
HOME = '<html><title>XooGallery</title><a href="gal.php?gal_id=1">Gallery</a> <a href="cat.php?cat_id=3">Category</a></html>'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _route(self, form):
        url = urlsplit(self.path)
        params = {k: v[0] for k, v in parse_qs(url.query, keep_blank_values=True).items()}
        params.update(form)
        if url.path == "/":
            return self._send(200, "<html><body>Another site</body></html>" if MODE == "other" else HOME)
        if MODE == "reflect":
            return self._send(200, "<html>You asked: " + html.escape(" ".join(params.values()), quote=False) + "</html>")
        page = self.page(url.path, params)
        if page is None:
            return self._send(404, "<html>Not found</html>")
        return self._send(*page)

    def do_GET(self):
        self._route({})

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode()
        self._route({k: v[0] for k, v in parse_qs(raw).items()})

    def pictures(self, path, params):
        """gal.php / photo.php / results.php: the value sits inside quotes."""
        name, ident = {"/gal.php": ("gal_id", "1"), "/photo.php": ("photo_id", "7"), "/results.php": ("p", None)}[path]
        value = params.get(name, "")
        if MODE not in ("vuln", "other"):  # "other": injectable, not recognised as XooGallery
            number = re.match(r"-?\d+", value)  # cast to an integer
            found = number is not None and number.group(0) == ident
        elif match := re.fullmatch(r"(\d+)' AND (\d+)=(\d+) AND '(\w+)'='(\w+)", value):
            found = match[1] == ident and match[2] == match[3] and match[4] == match[5]
        elif match := re.fullmatch(r"-\d+' OR (\d+)=(\d+)#", value):
            found = path == "/results.php" and match[1] == match[2]
        else:
            found = value == ident
        rows = "".join('<a href="photo.php?photo_id=7"><img alt="" src="upload/p%d.jpg"></a>' % i for i in range(3))
        return "<html><h1>Pictures</h1>" + (rows if found else "") + "</html>"

    def page(self, path, params):
        if path in ("/gal.php", "/photo.php", "/results.php"):
            return 200, self.pictures(path, params)
        if path != "/cat.php":
            return None
        value = params.get("cat_id", "")
        match = re.fullmatch(r"3\' AND (\d+)=(\d+) AND \'x\'=\'x", value)
        true = value == "3" or (MODE == "vuln" and match is not None and match.group(1) == match.group(2))
        if MODE != "vuln" and match:
            true = True  # the value is cast to an integer
        rows = "".join("<li><a href=\"photo.php?photo_id=%d\">Photo %d</a></li>" % (i, i) for i in range(12))
        return 200, "<html><h1>Category</h1><ul>" + (rows if true else "") + "</ul></html>"


if __name__ == "__main__":
    serve(Handler, HTTPServer)
