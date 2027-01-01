#!/usr/bin/env python3
"""WordPress plugin mock: Baidu SEO, Hotel Booking, ACF to REST API, WP EasyCart and Sermon Manager.

PRODUCT   plugin slug served
VERSION   announced version
STATE     open (reachable by visitors) | fixed (refused) | off (files present, plugin switched off)
          | login (export redirected to the login page) | https (export redirected elsewhere)
BIG       1: the Sermon Manager export is 9 MiB
PREFIX    directory WordPress lives under (default "")
NOPOSTS   1: ACF to REST API has no post to list
CATCHALL  1: every request gets the same page
"""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

PRODUCT = os.environ.get("PRODUCT", "")
VERSION = os.environ.get("VERSION", "1.0")
STATE = os.environ.get("STATE", "fixed")
PREFIX = os.environ.get("PREFIX", "")
NOPOSTS = os.environ.get("NOPOSTS") == "1"
CATCHALL = os.environ.get("CATCHALL") == "1"
BIG = os.environ.get("BIG") == "1"

TITLES = {
    "baiduseo": "=== SEO合集(支持百度/Google/Bing/头条推送) ===",
    "nd-booking": "=== Hotel Booking ===",
    "acf-to-rest-api": "=== ACF to REST API ===",
    "wp-easycart": "===Shopping Cart & eCommerce Store===",
    "sermon-manager-for-wordpress": "# Sermon Manager #  ",
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        try:
            self.wfile.write(data)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def _json(self, code, value):
        self._send(code, json.dumps(value, separators=(",", ":")), "application/json")

    def _error(self, code, name):
        self._json(code, {"code": name, "message": "Refused.", "data": {"status": code}})

    def _rest(self, route):
        if STATE != "off":
            if PRODUCT == "acf-to-rest-api" and route.startswith("/acf/v3/"):
                if STATE != "open":
                    return self._error(401, "rest_forbidden")
                if route == "/acf/v3/posts":
                    return self._json(200, [] if NOPOSTS else [{"id": 1, "acf": {"note": "NOCTIS_MOCK_VALUE"}}])
                if route == "/acf/v3/options/options":
                    return self._json(200, {"acf": []})
            if PRODUCT == "wp-easycart" and route == "/wp-easycart/v1/easycart_product":
                if STATE != "open":
                    return self._error(401, "rest_forbidden")
                return self._json(200, {"results": [{"id": "1", "text": "Mock product"}]})
        return self._error(404, "rest_no_route")

    def _redirect(self, location):
        self.send_response(302)
        self.send_header("Location", location)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def _export(self):
        if STATE == "off":
            return self._send(200, "")
        if STATE == "login":
            return self._redirect("/wp-login.php?redirect_to=wp-admin")
        if STATE == "https":
            return self._redirect("https://127.0.0.1" + self.path)
        if STATE != "open":
            return self._send(403, "Forbidden")
        pad = "<item><title>x</title></item>\n" * 310000 if BIG else ""
        return self._send(200, '<?xml version="1.0" encoding="UTF-8" ?>\n<rss version="2.0">\n<channel>\n'
                               "<wp:wxr_version>1.2</wp:wxr_version>\n<item><wp:post_type>wpfc_sermon</wp:post_type></item>\n"
                               + pad + "</channel>\n</rss>\n", "text/xml; charset=UTF-8")

    def do_GET(self):
        if CATCHALL:
            return self._send(200, "<html><body>Welcome</body></html>")
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        if url.path == PREFIX + "/" and "rest_route" in query:
            return self._rest(query["rest_route"][0])
        if url.path == PREFIX + "/wp-admin/admin-post.php":
            if PRODUCT == "sermon-manager-for-wordpress" and query.get("page") == ["sm-import-export"] and query.get("doimport") == ["exsm"]:
                return self._export()
            return self._send(200, "")
        if url.path == PREFIX + "/wp-content/plugins/%s/readme.txt" % PRODUCT:
            text = "%s\nStable tag: %s\n\n== Changelog ==\n\n= %s =\n* Release.\n" % (TITLES[PRODUCT], VERSION, VERSION)
            return self._send(200, text, "text/plain; charset=UTF-8")
        return self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
