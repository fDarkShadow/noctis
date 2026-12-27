#!/usr/bin/env python3
# Shared WordPress mock: Eduma theme, WP Hotel Booking, WP Pipes, Heateor Social Login, Newsletters.
# LOT_MODE: vuln | patched (image). PRODUCT: eduma | wphb | pipes | heateor | newsletters | other.
# MODE: versiononly (readme only), noreadme (flaw only), backport (old readme, route refused), old (WP Pipes 1.4.0),
#       catchall (every URL answers the same page echoing the request).
# Replies copy what a real WordPress 6.6 gives with each plugin release.
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

VULN = os.environ.get("LOT_MODE", "patched") == "vuln"
PRODUCT = os.environ.get("PRODUCT", "other")
MODE = os.environ.get("MODE", "")

VERSIONS = {"eduma": ("5.4.7", "5.4.8"), "wphb": ("2.0.9.2", "2.0.9.3"), "pipes": ("1.4.1", "1.4.2"),
            "heateor": ("1.1.32", "1.1.33"), "newsletters": ("4.9.5", "4.9.6")}
SLUGS = {"wphb": "wp-hotel-booking", "pipes": "wp-pipes", "heateor": "heateor-social-login",
         "newsletters": "newsletters-lite"}


def slashed(s):
    return s.replace("\\", "\\\\").replace('"', '\\"').replace("'", "\\'")


def readme(version):
    if PRODUCT == "wphb":
        return "=== WP Hotel Booking ===\nContributors: thimpress, leehld\nStable tag: %s\n" % version
    if PRODUCT == "pipes":
        return ("=== Plugin Name ===\nContributors: thimpress\nStable tag: trunk\n\nhttp://thimpress.com/pipes\n\n"
                "== Changelog ==\n\n= %s =\n~ Fixed: security.\n\n= 1.33 =\n+ Hooks.\n") % version
    if PRODUCT == "heateor":
        return "=== Heateor Social Login WordPress ===\nContributors: Heateor, the_champ\nStable tag: %s\n" % version
    return "=== Newsletters ===\nContributors: contrid\nStable tag: %s\n" % version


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

    def _version(self):
        old, fixed = VERSIONS[PRODUCT]
        if MODE == "old":
            return "1.4.0"
        if MODE == "backport":
            return old
        return old if VULN else fixed

    def _open(self):
        """The vulnerable code path is reachable."""
        return VULN and MODE not in ("versiononly", "backport")

    def _common(self, path):
        if MODE == "catchall":
            self._send(200, "<html>You asked for %s</html>" % html.escape(self.path, quote=False))
        elif PRODUCT == "other":
            self._send(404, "Not found")
        elif PRODUCT == "eduma" and path == "/wp-content/themes/eduma/style.css":
            self._send(200, "/*\nTheme Name: Eduma\nAuthor: ThimPress\nVersion: %s\n*/\n" % self._version(), "text/css")
        elif PRODUCT in SLUGS and path == "/wp-content/plugins/%s/readme.txt" % SLUGS[PRODUCT] and MODE != "noreadme":
            self._send(200, readme(self._version()), "text/plain")
        else:
            return False
        return True

    def do_GET(self):
        url = urlsplit(self.path)
        if self._common(url.path):
            return
        q = parse_qs(url.query)
        if PRODUCT == "wphb" and q.get("rest_route") == ["/wphb/v1/admin/rooms/manager-bookings"]:
            if self._open():
                return self._send(200, '{"status":"error","message":"Error: Timer invalid.","data":{}}', "application/json")
            if MODE == "versiononly":
                return self._send(404, "Not found")
            return self._send(401, '{"code":"rest_forbidden","message":"Sorry, you are not allowed to do that.","data":{"status":401}}', "application/json")
        if PRODUCT == "pipes" and q.get("pipes") == ["cron"] and q.get("task") == ["cronjob"] and "x1" in q:
            x1 = q["x1"][0]
            if not self._open():
                x1 = html.escape(x1.split("<")[0] + x1.split(">", 1)[-1] if "<" in x1 else x1)
            return self._send(200, '\ufeff<meta http-equiv="content-type" content="text/html; charset=%s"/>Access denied.' % slashed(x1))
        self._send(404, "Not found")

    def do_POST(self):
        url = urlsplit(self.path)
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8", "replace")
        if self._common(url.path):
            return
        f = parse_qs(body)
        if PRODUCT == "heateor" and url.path == "/index.php" and "heateor_sl_email_submit" in f and MODE != "versiononly":
            uid = slashed(f.get("heateor_sl_unique_id", [""])[0])
            if not VULN:
                uid = html.escape(uid)
            return self._send(200, '<div style="color:red">Email address is not valid</div>\n'
                                   '<input name="heateor_sl_unique_id" value="%s" type="hidden"/>\n' % uid)
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
