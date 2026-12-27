#!/usr/bin/env python3
# WordPress with LearnPress (CVE-2024-11868, CVE-2024-5483, CVE-2024-6088), replies as a local WordPress gave them
# with 4.2.6.8, 4.2.6.8.1, 4.2.6.9, 4.2.7.3 and 4.2.7.4. Modes (MODE):
#   vuln        4.2.6.8, registration disabled
#   patched     4.2.7.4, registration disabled
#   regopen     4.2.6.8, registration enabled
#   readmeonly  4.2.6.8, REST API and login page unreachable
#   oldstatus   4.2.6.3 material reply ("status":200)
#   other       not WordPress
#   catchall    every request gets the same "success" reply, no readme
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

MODE = os.environ.get("MODE", "patched")
VERSION = "4.2.7.4" if MODE == "patched" else "4.2.6.8"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json", headers=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for k, v in (("X-Robots-Tag", "noindex"), *headers):
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _missing(self):
        self._send(404, '{"code":"rest_no_route","message":"No route was found matching the URL and request method.","data":{"status":404}}')

    def do_GET(self):
        url = urlsplit(self.path)
        if MODE == "catchall":
            return self._send(200, '{"status":"success","message":"ok","data":{}}')
        if MODE == "other":
            return self._send(404, "Not found", "text/plain")
        if url.path == "/wp-content/plugins/learnpress/readme.txt":
            return self._send(200, "=== LearnPress - WordPress LMS Plugin ===\nContributors: thimpress\nStable tag: "
                                   + VERSION + "\n\n== Changelog ==\n\n= " + VERSION + " =\n~ Fixed\n", "text/plain")
        if MODE == "readmeonly":
            return self._send(404, "Not found", "text/plain")
        if url.path == "/wp-login.php" and url.query == "action=register":
            if MODE == "regopen":
                return self._send(200, "<form id='registerform'></form>", "text/html")
            return self._send(302, "", "text/html", [("Location", "http://wp.invalid/wp-login.php?registration=disabled")])
        q = parse_qs(url.query)
        route = q.get("rest_route", [url.path[len("/wp-json"):] if url.path.startswith("/wp-json/") else ""])[0]
        if route == "/learnpress/v1/users":
            if MODE == "patched":
                return self._send(200, "false")
            if "roles[]" in q:
                return self._send(401, '{"code":"rest_user_cannot_view","message":"Sorry, you are not allowed to filter users by role.","data":{"status":401}}')
            return self._send(200, "[]")
        # LearnPress loads lp/v1 only when the URL contains /wp-json/.
        if url.path.startswith("/wp-json/lp/v1/material/item-materials/"):
            if MODE == "patched":
                return self._send(401, '{"code":"rest_forbidden","message":"Sorry, you are not allowed to do that.","data":{"status":401}}')
            status = "200" if MODE == "oldstatus" else '"success"'
            return self._send(200, '{"status":' + status + ',"message":"Empty material!","data":{}}')
        self._missing()

    def do_POST(self):
        url = urlsplit(self.path)
        if MODE == "catchall":
            return self.do_GET()
        if MODE in ("other", "readmeonly") or parse_qs(url.query).get("rest_route") != ["/learnpress/v1/token/register"]:
            return self._missing()
        if MODE == "patched":
            return self._send(403, '{"code":"registration-not-allow","message":"System WordPress does not allow register.","data":{"status":403}}')
        self._send(403, '{"code":"registration-error-invalid-email","message":"Please provide a valid email address.","data":{"status":403}}')


if __name__ == "__main__":
    serve(Handler, HTTPServer)
