#!/usr/bin/env python3
"""Mock for four WordPress plugin tests (CVE-2024-1210, -12103, -12158, -12159).

PRODUCT: ld (LearnDash REST quiz list), cnc (Content No Cache AJAX action), upc (Popup MailChimp readme),
muz (Muzaara phpinfo script). MODE: vuln, patched, other (another product), catchall (every request gets the
vulnerable-looking reply), blocked (cnc only: admin-ajax.php answers 403),
rootok (cnc only: the web root answers OK to every POST, the vulnerable WordPress is under PREFIX),
statusonly (cnc only: 0.1.5, checks the post status but not the password). PREFIX: WordPress sub-directory.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

PRODUCT = os.environ.get("PRODUCT", "ld")
MODE = os.environ.get("MODE", "patched")
PREFIX = os.environ.get("PREFIX", "")
FIXED = MODE == "patched"
STATUS_CHECK = MODE in ("patched", "statusonly")

QUIZ = ('[{"id":7,"type":"sfwd-quiz","link":"/quizzes/lab/","title":{"rendered":"Lab"},'
        '"quiz_materials":{"rendered":""}}]')
PHPINFO = ("================= PHP GENERAL INFORMATION\n<h1 class=\"p\">PHP Version 8.1.2</h1>\n"
           "================= PHP EXTENSION INFORMATION\nThe PHP Extension grpc is not installed\n")
READMES = {
    "cnc": ("content-no-cache", "=== Content No Cache | Serve uncached partial content ===\nStable tag: %s\n",
            "0.1.6", "0.1.1"),
    "upc": ("ultimate-popup-creator", "=== Popup - MailChimp, GetResponse and ActiveCampaign Intergrations ===\n"
            "Stable tag: %s\n", "3.2.7", "3.2.6"),
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _missing(self):
        self._send(404, "Not found", "text/plain")

    def do_GET(self):
        url = urlsplit(self.path)
        if PRODUCT == "ld":
            route = parse_qs(url.query).get("rest_route", [url.path[len(PREFIX):].replace("/wp-json", "", 1)])[0]
            if MODE == "catchall":
                return self._send(200, QUIZ, "application/json")
            if MODE == "other" or route != "/ldlms/v1/sfwd-quiz":
                return self._send(404, '{"code":"rest_no_route"}', "application/json")
            if FIXED:
                return self._send(401, '{"code":"rest_forbidden"}', "application/json")
            return self._send(200, QUIZ, "application/json")
        if PRODUCT == "muz":
            if MODE == "catchall":
                return self._send(200, PHPINFO)
            script = PREFIX + ("/wp-content/plugins/muzaara-adwords-optimize-dashboard/lib/muzaara/lib/"
                               "google-ads-php/scripts/print_php_information.php")
            if url.path == script and MODE == "vuln":
                return self._send(200, PHPINFO)
            return self._missing()
        slug, readme, fixed, vulnerable = READMES[PRODUCT]
        if MODE == "catchall":
            return self._send(200, "<html><body>Welcome</body></html>")
        if url.path == "%s/wp-content/plugins/%s/readme.txt" % (PREFIX, slug):
            if MODE == "other":
                readme = "=== Some Other Plugin ===\nStable tag: %s\n"
            version = "0.1.5" if MODE == "statusonly" else fixed if FIXED else vulnerable
            return self._send(200, readme % version, "text/plain")
        self._missing()

    def do_POST(self):
        form = parse_qs(self.rfile.read(int(self.headers.get("Content-Length", 0))).decode("latin-1"))
        if MODE == "catchall":
            return self._send(200, "")
        if MODE == "rootok" and urlsplit(self.path).path == "/wp-admin/admin-ajax.php":
            return self._send(200, "OK")
        if PRODUCT != "cnc" or MODE == "other" or urlsplit(self.path).path != PREFIX + "/wp-admin/admin-ajax.php":
            return self._missing()
        if MODE == "blocked":
            return self._send(403, "<html>Forbidden</html>")
        if form.get("action") != ["eos_dyn_get_content"]:
            return self._send(400, "0")
        self._send(200, "Private content" if STATUS_CHECK else "")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
