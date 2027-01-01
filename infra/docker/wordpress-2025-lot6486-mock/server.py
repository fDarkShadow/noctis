#!/usr/bin/env python3
"""WordPress mock for the 2025 lot 6486: Search Exclude, MultiVendorX, MyTicket Events and the MediCenter theme.

LOT_MODE: vuln, patched, version (vulnerable releases whose active proof cannot answer), subdir (a fixed
site at the web root, an old Search Exclude readme under /blog), other (other products at the
same paths), catchall (every request gets the same proof-like reply).
"""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("LOT_MODE", "patched")
OLD = MODE in ("vuln", "version", "other")

SETTINGS = json.dumps({"entries": {"post": {"all": False, "ids": []}}, "taxonomies": {}, "author": {"all": False, "ids": []}})
PACKAGE = json.dumps({"layout": '{\n\t"name": "myticket-test",\n\t"scripts": {"build": "wp-scripts build"}\n}', "success": True}, separators=(",", ":"))
NO_ROUTE = '{"code":"rest_no_route","message":"No route was found."}'


def readme(name, version):
    if MODE == "other":
        name = "Another Plugin"
    return "=== %s ===\nStable tag: %s\n" % (name, version)


FILES = {
    "/wp-content/plugins/search-exclude/readme.txt":
        readme("Search Exclude", ("2.1.0" if MODE == "version" else "2.4.9") if OLD else "2.5.0"),
    "/wp-content/plugins/dc-woocommerce-multi-vendor/readme.txt":
        readme("MultiVendorX - WooCommerce Multivendor Marketplace", "4.2.19" if OLD else "4.2.20"),
    "/wp-content/plugins/myticket-events/readme.txt": readme("MyTicket Events", "1.2.4" if OLD else "1.2.5").replace("=== ", "").replace(" ===", ""),
    "/wp-content/themes/medicenter/style.css": "/*\nTheme Name: %s\nVersion: %s\n*/\n"
        % ("Another Theme" if MODE == "other" else "MediCenter", "14.6" if OLD else "14.7"),
}


if MODE == "subdir":
    FILES["/blog/wp-content/plugins/search-exclude/readme.txt"] = readme("Search Exclude", "2.4.9")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        if MODE == "catchall":
            return self._send(200, SETTINGS)
        route = parse_qs(url.query).get("rest_route", [""])[0] or url.path.replace("/wp-json", "", 1)
        if route == "/quadlayers/search-exclude/settings":
            if MODE == "vuln":
                return self._send(200, SETTINGS)
            if MODE == "patched" or (MODE == "subdir" and not url.path.startswith("/blog")):
                return self._send(401, '{"code":"rest_forbidden","message":"Sorry, you are not allowed to do that."}')
        if url.path in FILES:
            return self._send(200, FILES[url.path], "text/plain")
        return self._send(404, NO_ROUTE)

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode(errors="replace")
        if MODE == "catchall":
            return self._send(200, PACKAGE)
        form = parse_qs(raw)
        if urlsplit(self.path).path == "/wp-admin/admin-ajax.php" and form.get("action") == ["myticket_events_get_templates"]:
            if MODE == "vuln" and form.get("layout") == ["../../../../plugins/myticket-events/package"]:
                return self._send(200, PACKAGE)
            if MODE != "other":
                return self._send(200, '{"success":true}')
        return self._send(400, "0", "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
