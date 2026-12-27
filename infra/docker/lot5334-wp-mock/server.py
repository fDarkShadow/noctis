#!/usr/bin/env python3
"""WordPress mock for Friends, Directorist, Evergreen Content Poster and LearnDash (lot 5334).

MOCK_PRODUCT: friends | directorist | evergreen | learndash | other
MOCK_MODE (optional): versiononly (active endpoint closed, old version still announced),
                      oldrelease (Directorist release older than the users route),
                      libs (LearnDash page with only bundled libraries carrying old versions)
MOCK_VARIANT: vuln | patched
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("MOCK_VARIANT", "patched") == "vuln"
PRODUCT = os.environ.get("MOCK_PRODUCT", "other")
MODE = os.environ.get("MOCK_MODE", "")
OPEN = VULN and MODE == ""


def readme(title, author, version):
    return f"=== {title} ===\nContributors: {author}\nStable tag: {version}\n\n== Changelog ==\n\n= {version} =\n* Changes.\n"


FILES = {
    "friends": ("/wp-content/plugins/friends/README.md",
                "# Friends\n\n- Contributors: akirk\n- Stable tag: %s\n\nFriends for WordPress.\n" % ("3.2.1" if VULN else "3.2.2")),
    "directorist": ("/wp-content/plugins/directorist/readme.txt",
                    readme("Directorist: AI-Powered Business Directory Plugin", "wpwax", "8.0.12" if VULN else "8.1")),
    "evergreen": ("/wp-content/plugins/evergreen-content-poster/README.txt",
                  readme("Evergreen Content Poster - Auto Post and Schedule Your Best Content to Social Media", "evergreen",
                         "1.4.4" if VULN else "1.4.5")),
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json; charset=UTF-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _route(self):
        url = urlsplit(self.path)
        return url.path, parse_qs(url.query).get("rest_route", [""])[0]

    def do_GET(self):
        path, route = self._route()
        if MODE == "oldrelease" and path == FILES["directorist"][0]:
            self._send(200, readme("Directorist - Business Directory Plugin", "wpwax", "6.5.8"), "text/plain")
        elif MODE == "oldrelease":
            self._send(404, "Not found", "text/plain")
        elif PRODUCT in FILES and path == FILES[PRODUCT][0]:
            self._send(200, FILES[PRODUCT][1], "text/plain")
        elif PRODUCT == "directorist" and route == "/directorist/v1/users":
            # Fixed releases only list accounts that published a listing.
            if OPEN:
                self._send(200, '[{"id":1,"listings_count":0},{"id":2,"listings_count":3}]')
            else:
                self._send(200, '[{"id":2,"listings_count":3}]')
        elif PRODUCT == "learndash" and route in ("/wp/v2/sfwd-question", "/wp/v2/sfwd-assignment"):
            if OPEN:
                self._send(200, '[{"id":7,"type":"%s"}]' % route.rsplit("/", 1)[1])
            else:
                self._send(401, '{"code":"rest_forbidden","message":"Sorry, you are not allowed to do that.","data":{"status":401}}')
        elif PRODUCT == "learndash" and path == "/" and not route:
            version = "4.10.0" if VULN else "4.10.3"
            base = "/wp-content/plugins/sfwd-lms/"
            if MODE == "libs":
                links = f'<link rel="stylesheet" href="{base}assets/css/select2.min.css?ver=4.0.3">'
            else:
                links = f'<link rel="stylesheet" href="{base}themes/ld30/assets/css/learndash.min.css?ver={version}">'
            self._send(200, f"<html><head>{links}</head><body>Courses</body></html>", "text/html")
        elif route:
            self._send(404, '{"code":"rest_no_route","message":"No route was found matching the URL and request method.","data":{"status":404}}')
        else:
            self._send(404, "Not found", "text/plain")

    def do_POST(self):
        path, route = self._route()
        data = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8", "replace")
        if PRODUCT == "friends" and route == "/friends/v1/friend-request" and not data:
            if OPEN:
                self._send(403, '{"code":"friends_unsupported_protocol_version","message":"Incompatible Friends protocol version.","data":{"status":403}}')
            elif VULN:
                self._send(404, '{"code":"rest_no_route","message":"No route.","data":{"status":404}}')
            else:
                self._send(400, '{"code":"rest_missing_callback_param","message":"Missing parameter(s): url, key, version","data":{"status":400}}')
        elif PRODUCT == "evergreen" and path == "/wp-admin/admin-ajax.php":
            form = parse_qs(data)
            if OPEN and form.get("action") == ["delete_network_post"] and form.get("post_ref") == ["-1"]:
                self._send(200, '{"success":false,"data":"error"}')
            else:
                self._send(400, "0", "text/html")
        else:
            self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
