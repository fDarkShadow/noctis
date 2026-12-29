#!/usr/bin/env python3
import html
import json
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

# vuln: affected releases, the calculator writes the rate back raw; patched: fixed releases, rate escaped;
# other: other products; subdir: affected, under /blog; assets: affected, WorkScout and Support Board without
# readme or loader tag, no calculator page; libs: WorkScout page with bundled libraries and 1.0.0 assets only;
# stale: two-part WorkScout readme tag with fixed assets; echo: every page
# writes the request back.
MODE = os.environ.get("LOT6242_MODE", "patched")
FIXED = MODE == "patched"
PLUGINS = "/wp-content/plugins/"
FORM = ('<form class="sfc_calculator" method="post"><div><label>Interest Rate<br />'
        '<input type="text" name="r" value="%s" /></label></div></form>')


def readme(slug):
    if slug == "workscout-core" and MODE == "stale":
        return "=== WorkScout Core ===\nStable tag: 1.0\n"
    if slug == "workscout-core" and MODE not in ("assets", "libs"):
        return "=== WorkScout Core ===\nContributors: purethemes\nStable tag: %s\n" % ("1.7.06" if FIXED else "1.7.05")
    if slug == "posts-table-filterable":
        return ("=== TableOn - WordPress Posts Table Filterable ===\nStable tag: %s\n"
                % ("1.0.6" if FIXED else "1.0.5.1"))
    if slug == "simple-finance-calculator":
        return "=== Simple Finance Calculator ===\nContributors: weissmike\nStable tag: 1.0\n"
    return None


def home():
    asset = '<script src="/wp-content/plugins/workscout-core/%s?ver=%s"></script>'
    tags = [asset % ("assets/js/leaflet.min.js", "1.6.0"), asset % ("assets/js/chosen.jquery.js", "1.8.7")]
    if MODE == "libs":
        tags.append(asset % ("assets/js/owl.carousel.js", "1.0.0"))
        tags.append(asset % ("assets/css/style.css", "1.0.0"))
    if MODE == "stale":
        tags.append(asset % ("assets/js/workscout-core.js", "1.7.11"))
    elif MODE != "libs":
        tags.append(asset % ("assets/js/workscout-core.js", "1.7.06" if FIXED else "1.7.01"))
    if MODE not in ("assets", "libs"):
        tags.append('<script id="sbinit-js" src="/wp-content/plugins/supportboard/supportboard/js/main.js?ver=%s">'
                    '</script>' % ("3.8.7" if FIXED else "3.8.6"))
    return "<html><head>%s</head><body>Home</body></html>" % "".join(tags)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _route(self):
        url = urlsplit(self.path)
        path = url.path
        if MODE == "subdir":
            if not path.startswith("/blog/"):
                return None, None
            path = path[len("/blog"):]
        return path, parse_qs(url.query)

    def do_GET(self):
        path, query = self._route()
        if MODE == "echo":
            return self._send(200, self.path)
        if path is None:
            return self._send(404, "Not found")
        if MODE == "other":
            if path.endswith("/readme.txt"):
                return self._send(200, "=== Another Plugin ===\nStable tag: 1.0\n", "text/plain")
            if path.endswith("/style.css"):
                return self._send(200, "/*\nTheme Name: Another\nVersion: 1.0\n*/\n", "text/css")
            return self._send(200, '<html><script src="/wp-content/plugins/other/app.js?ver=1.0.0"></script></html>')
        if path == "/wp-content/themes/sonaar/style.css":
            return self._send(200, "/*\nTheme Name: Sonaar\nAuthor: Sonaar Music\nVersion: %s\n*/\n"
                              % ("4.27.5" if FIXED else "4.27.4"), "text/css")
        parts = path[len(PLUGINS):].split("/") if path.startswith(PLUGINS) else []
        if len(parts) == 2 and parts[1] == "readme.txt" and readme(parts[0]):
            return self._send(200, readme(parts[0]), "text/plain; charset=UTF-8")
        if MODE == "assets" and path == "/wp-content/plugins/supportboard/supportboard/sw.js":
            return self._send(200, "const SB_CACHE_NAME = 'sb-v3.8.6';\n", "application/javascript")
        if path == "/" and query.get("rest_route") == ["/wp/v2/pages"]:
            link = "http://lab.example/%s?page_id=4" % ("blog/" if MODE == "subdir" else "")
            pages = [] if MODE in ("assets", "libs") else [{"id": 4, "link": link,
                                                            "content": {"rendered": FORM % ""}}]
            return self._send(200, json.dumps(pages), "application/json")
        if path == "/":
            return self._send(200, home())
        self._send(404, "Not found")

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length).decode("utf-8", "replace")
        if MODE == "echo":
            return self._send(200, self.path + body)
        path, query = self._route()
        if MODE in ("other", "assets", "libs") or path != "/" or query.get("page_id") != ["4"]:
            return self._send(404, "Not found")
        rate = re.sub(r'(["\'\\])', r"\\\1", parse_qs(body).get("r", [""])[0])  # WordPress magic quotes
        self._send(200, "<html><body>%s</body></html>" % (FORM % (html.escape(rate) if FIXED else rate)))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
