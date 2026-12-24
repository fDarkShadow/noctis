#!/usr/bin/env python3
# WordPress sites carrying one of the themes or plugins of CVE-2025-52815/52816/53198/53204/53207.
# MOCK_PRODUCT selects the slug. MOCK_MODE: vuln or patched (first version outside the range). MOCK_PREFIX: sub-directory install.
# MOCK_VARIANT: other (different product under the same path), vendor (same name, another author),
# nohandler (old version, handler blocked), noversion (version file hidden), catchall (same reply to every request).
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

PRODUCT = os.environ.get("MOCK_PRODUCT", "houzez")
MODE = os.environ.get("MOCK_MODE", "patched")
VARIANT = os.environ.get("MOCK_VARIANT", "")
PREFIX = os.environ.get("MOCK_PREFIX", "")

KIND, TITLE, VENDOR, BAD, GOOD = {
    "citygov": ("theme", "CityGov", "AncoraThemes", "1.9", "1.9.1"),
    "zita": ("theme", "Zita", "themehunk", "1.6.5", "1.6.10"),
    "houzez": ("theme", "Houzez", "Favethemes", "4.0.4", "4.0.5"),
    "eventlist": ("plugin", "Event List", "Ovatheme", "1.9.2", "1.9.3"),
    "wp-travel-blocks": ("plugin", "WP Travel Gutenberg Blocks", "wptravel", "3.9.0", "3.9.1"),
}[PRODUCT]
VERSION = GOOD if MODE == "patched" else BAD
if VARIANT == "other":
    TITLE, VENDOR = "Some Other Product", "Somebody"
elif VARIANT == "vendor":
    VENDOR = "Somebody"
# The handler exists only on the affected releases of the two products that ship it.
HANDLER = MODE == "vuln" and VARIANT not in ("other", "vendor", "nohandler")
NAMESPACE = "/wp-travel-blocks/v1/"
ERROR = '{"error":true,"success":false,"error_code":"no_template_data","response":"Template data not found."}'


def version_file():
    if KIND == "theme":
        return f"/*\nTheme Name: {TITLE}\nAuthor: {VENDOR}\nVersion: {VERSION}\nText Domain: {PRODUCT}\n*/\n"
    return f"=== {TITLE} ===\nContributors: x\nStable tag: {VERSION}\n\n== Changelog ==\n\n= {VERSION} =\n* Update.\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def reply(self, code, data, ctype="text/html"):
        data = data.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def catchall(self):
        # A trap that answers every request with both products' markers.
        self.reply(200 if self.command == "POST" else 401,
                   '<article id="no-results" class="zita-article"><div class="no-results not-found"></div></article>' + ERROR)

    def do_GET(self):
        if VARIANT == "catchall":
            return self.catchall()
        url = urlsplit(self.path)
        folder, name = ("themes", "style.css") if KIND == "theme" else ("plugins", "readme.txt")
        if url.path == f"{PREFIX}/wp-content/{folder}/{PRODUCT}/{name}" and VARIANT != "noversion":
            return self.reply(200, version_file(), "text/css" if KIND == "theme" else "text/plain")
        if PRODUCT == "wp-travel-blocks":
            # The query form of a REST route is only served by the site's own front page.
            route = parse_qs(url.query).get("rest_route", [""])[0] if url.path == f"{PREFIX}/" else ""
            if url.path == f"{PREFIX}/wp-json{NAMESPACE}get_template_data/":
                route = f"{NAMESPACE}get_template_data/"
            if route == f"{NAMESPACE}get_template_data/" and HANDLER:
                return self.reply(401, ERROR, "application/json")
            if route or url.path.startswith(f"{PREFIX}/wp-json/"):
                return self.reply(404, '{"code":"rest_no_route","data":{"status":404}}', "application/json")
        return self.reply(404, "Not found")

    def do_POST(self):
        if VARIANT == "catchall":
            return self.catchall()
        form = parse_qs(self.rfile.read(int(self.headers.get("Content-Length", 0))).decode())
        ajax = urlsplit(self.path).path == f"{PREFIX}/wp-admin/admin-ajax.php"
        if ajax and PRODUCT == "zita" and HANDLER and form.get("action") == ["zita_load_more_posts"]:
            if form.get("context") == ["none"]:
                return self.reply(200, '<article id="no-results" class="zita-article">\n<div class="no-results not-found">Nothing Found</div>\n</article>\n')
            return self.reply(200, '<article id="post-1" class="zita-article post-1 type-post status-publish">\nHello world!\n</article>\n')
        return self.reply(400, "0")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
