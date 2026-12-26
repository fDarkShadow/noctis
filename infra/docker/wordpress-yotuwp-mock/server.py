#!/usr/bin/env python3
"""Video Gallery by YotuWP mock (CVE-2024-4258).

YOTU_MODE:
  vuln     1.3.13: the template name is included without cleaning
  patched  1.4: the template name is reduced to a file name
  always   every admin-ajax request answers with the OPML document (catch-all, must stay clean)
YOTU_GALLERY: where the gallery shortcode is shown: home (default), page (only a page found
through the REST search), none.
YOTU_PREFIX: install directory (e.g. /wordpress).
"""
import base64
import json
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("YOTU_MODE", "patched")
GALLERY = os.environ.get("YOTU_GALLERY", "home")
PREFIX = os.environ.get("YOTU_PREFIX", "")
NONCE = "3989c1661b"
VERSION = "1.3.13" if MODE == "vuln" else "1.4"
README = "=== Video Gallery - YouTube Playlist, Channel Gallery by YotuWP ===\nContributors: yotuwp\nStable tag: %s\n\n== Changelog ==\n\n= %s =\n* Release.\n" % (VERSION, VERSION)
OPML = '<?xml version="1.0"?>\n<opml version="1.0">\n\t<head>\n\t\t<dateCreated>Sat, 26 Dec 2026 16:31:07 GMT</dateCreated>\n\t\t<!-- generator="WordPress/6.4.3" -->\n\t</head>\n\t<body>\n</body>\n</opml>\n'


def js(value):
    return json.dumps(value, separators=(",", ":")).replace("/", "\\/")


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

    def _page(self, with_gallery):
        script = ""
        if with_gallery:
            url = "http://%s%s/wp-admin/admin-ajax.php" % (self.headers.get("Host"), PREFIX)
            script = "<script>var yotujs = {\"ajax_url\":%s,\"player\":{\"mode\":\"large\"},\"lang\":{\"1\":\"x\"},\"security\":\"%s\"};</script>" % (js(url), NONCE)
        self._send(200, "<html><body><h1>Blog</h1>%s</body></html>" % script)

    def do_GET(self):
        u = urlsplit(self.path)
        if not u.path.startswith(PREFIX + "/"):
            return self._send(404, "Not found")
        path = u.path[len(PREFIX):]
        route = parse_qs(u.query).get("rest_route", [""])[0]
        if path == "/wp-content/plugins/yotuwp-easy-youtube-embed/readme.txt":
            return self._send(200, README, "text/plain")
        if path == "/" and route == "/wp/v2/pages" and GALLERY == "page":
            link = "http://%s%s/videos/" % (self.headers.get("Host"), PREFIX)
            return self._send(200, "[{\"link\":%s}]" % js(link), "application/json")
        if path == "/" and route:
            return self._send(200, "[]", "application/json")
        if path == "/":
            return self._page(GALLERY == "home")
        if path == "/videos/" and GALLERY == "page":
            return self._page(True)
        self._send(404, "Not found")

    def do_POST(self):
        form = parse_qs(self.rfile.read(int(self.headers.get("Content-Length", "0") or 0)).decode("utf-8", "replace"))
        if self.path != PREFIX + "/wp-admin/admin-ajax.php" or form.get("action") != ["yotu_pagination"]:
            return self._send(404, "Not found")
        answer = lambda html: self._send(200, js({"html": html, "items": [], "settings": {}, "error": True}), "application/json")
        if MODE == "always":
            return answer(OPML)
        if form.get("security") != [NONCE]:
            return self._send(403, "-1")
        template = json.loads(base64.b64decode(form["settings"][0]))["template"]
        if MODE == "patched":
            template = re.sub(r"[/\\]", "", template).strip(".-_")
        if template == "../../../../wp-links-opml":
            return answer(OPML)
        answer("Template not found : " + template)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
