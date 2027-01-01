#!/usr/bin/env python3
"""WordPress plugin mock: myCred, WhyDonate, ZoloBlocks, WPComplete and CoSchedule handlers open to visitors.

PRODUCT   plugin slug served
VERSION   announced version
STATE     open (handler open to visitors) | fixed | off (files present, plugin switched off) | blocked (API filtered)
PREFIX    directory WordPress lives under (default "")
CATCHALL  1: every admin-ajax action gets the proof answer of the plugin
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
CATCHALL = os.environ.get("CATCHALL") == "1"

# slug: (readme file, readme title)
PRODUCTS = {
    "mycred": ("readme.txt", "=== myCred - Points Management System ==="),
    "wp-whydonate": ("README.txt", "\ufeff=== WhyDonate - FREE Donate button - Crowdfunding - Fundraising ==="),
    "zoloblocks": ("readme.txt", "=== ZoloBlocks - Gutenberg Block Editor Plugin ==="),
    "wpcomplete": ("README.txt", "=== WPComplete ==="),
    "coschedule-by-todaymade": ("readme.txt", "=== CoSchedule ==="),
}
# admin-ajax: (action, answer when open)
AJAX = {
    "wp-whydonate": ("make_donation", "0"),
    "wpcomplete": ("wpc_delete_button", "false"),
    "coschedule-by-todaymade": ("tm_aj_set_custom_post_types", "Exception: Invalid API call. Missing argument(s)."),
}


def rest_error(code):
    return json.dumps({"code": code, "message": "Refused.", "data": {"status": 403}})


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

    def _rest(self, route):
        if STATE == "blocked":
            return self._send(401, rest_error("rest_login_required"), "application/json")
        if PRODUCT == "mycred" and route == "/mycred/v1/get-core-addons" and STATE != "off":
            if STATE == "open":
                return self._send(200, '["badges","cash-creds"]', "application/json")
            return self._send(403, rest_error("rest_missing_nonce"), "application/json")
        if PRODUCT == "zoloblocks" and route == "/zolo/v1" and STATE != "off":
            names = ["", "/posts", "/meta-list"]
            if STATE == "open":
                names += ["/templates", "/demos", "/page-templates"]
            index = {"namespace": "zolo/v1", "routes": {"/zolo/v1" + n: {"namespace": "zolo/v1"} for n in names}}
            return self._send(200, json.dumps(index, separators=(",", ":")).replace("/", "\\/"), "application/json")
        return self._send(404, rest_error("rest_no_route"), "application/json")

    def _ajax(self, action):
        if PRODUCT not in AJAX:
            return self._send(400, "0")
        name, answer = AJAX[PRODUCT]
        if STATE == "blocked":
            return self._send(403, "Forbidden")
        # CoSchedule keeps its handler in the fixed release
        open_states = ("open", "fixed") if PRODUCT == "coschedule-by-todaymade" else ("open",)
        if CATCHALL or (action == name and STATE in open_states):
            return self._send(200, answer)
        return self._send(400, "0")

    def _route(self, body):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        readme, title = PRODUCTS[PRODUCT]
        if url.path == PREFIX + "/wp-admin/admin-ajax.php":
            return self._ajax(parse_qs(body).get("action", [""])[0])
        if url.path == PREFIX + "/" and "rest_route" in query:
            return self._rest(query["rest_route"][0])
        if url.path == PREFIX + "/wp-content/plugins/%s/%s" % (PRODUCT, readme):
            text = "%s\nStable tag: %s\n\n== Changelog ==\n\n= %s =\n* Release.\n" % (title, VERSION, VERSION)
            return self._send(200, text, "text/plain; charset=UTF-8")
        return self._send(404, "Not found")

    def do_GET(self):
        self._route("")

    def do_POST(self):
        self._route(self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8", "replace"))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
