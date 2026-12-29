#!/usr/bin/env python3
"""Mock of five WordPress plugins (GA4WP, Advanced WC Analytics, WP BackItUp, Leadpages, Easy Property Listings).

WP6322_FIXED=1 serves the fixed releases. WP6322_MODE: "noprobe" hides the vulnerable handlers (version only),
"noreadme" hides the readme files, "catchall" serves the affected readmes and answers any other request
with the proof bodies. WP6322_HIDE names one plugin that is not installed.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

FIXED = os.environ.get("WP6322_FIXED", "0") == "1"
MODE = os.environ.get("WP6322_MODE", "")
HIDE = os.environ.get("WP6322_HIDE", "")
CALLBACK = "some error occured please try again after some time or use manual connect method"
EXPORT = "YToyOntzOjg6ImN1cnJlbmN5IjtzOjM6IkFVRCI7czo1OiJkZWJ1ZyI7aTowO30="


def readme(title, stable, *changelog):
    body = "=== %s ===\nStable tag: %s\n\n== Changelog ==\n\n" % (title, stable)
    return body + "".join("= %s =\n* Changes.\n\n" % v for v in changelog)


def readmes():
    if FIXED:
        return {
            "ga-for-wp": readme("TrueAna \u2013 True Analytics Dashboard", "3.0.0", "3.0.0", "2.10.0"),
            "advance-wc-analytics": readme("AWCA - The Great Analytics Insights for Your eStore", "4.0.0", "4.0.0"),
            "wp-backitup": readme("WP BackItUp Community Edition", "2.1.0", "2.2.0", "2.1.0"),
            "leadpages": readme("Leadpages", "1.1.4", "1.1.4", "1.1.3"),
            "easy-property-listings": readme("Easy Property Listings", "3.5.21"),
        }
    return {
        "ga-for-wp": readme("GA4WP - Analytics Dashboard for the Website", "2.10.0", "2.10.0"),
        "advance-wc-analytics": readme("AWCA - The Great Analytics Insights for Your eStore", "3.19.0", "3.19.0"),
        # 2.1.0 really ships a Stable tag of 2.0.0 and the old two-part changelog titles.
        "wp-backitup": readme("WP BackItUp Community Edition", "2.0.0", "2.10", "2.00", "1.50"),
        "leadpages": readme("Leadpages", "1.1.3", "1.1.3"),
        "easy-property-listings": readme("Easy Property Listings", "3.5.20"),
    }


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8", headers=()):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        path, q = url.path, parse_qs(url.query, keep_blank_values=True)
        export = [("Content-Disposition", "attachment; filename=epl-settings-export.txt")]
        if MODE == "catchall" and not path.endswith("/readme.txt"):
            if "leadpages" in self.path:
                return self._send(200, '{"isLoggedIn":false}', "application/json")
            if "admin-post.php" in path:
                return self._send(200, EXPORT, "application/octet-stream", export)
            return self._send(200, CALLBACK)
        route = q.get("rest_route", [path[len("/wp-json"):] if path.startswith("/wp-json/") else ""])[0]
        if path.startswith("/wp-content/plugins/") and path.endswith("/readme.txt"):
            slug = path.split("/")[3]
            if MODE != "noreadme" and slug != HIDE and slug in readmes():
                return self._send(200, readmes()[slug], "text/plain; charset=UTF-8")
            return self._send(404, "Not found")
        if route:
            if route == "/leadpages/v1/oauth2/status" and MODE != "noprobe":
                if FIXED:
                    return self._send(401, '{"code":"rest_forbidden","message":"Sorry, you are not allowed to do that."}', "application/json")
                return self._send(200, '{"isLoggedIn":false}', "application/json")
            return self._send(404, '{"code":"rest_no_route"}', "application/json")
        if path == "/wp-admin/admin-post.php":
            if not FIXED and MODE != "noprobe" and q.get("page") == ["epl-tools"] and q.get("action") == ["export"]:
                return self._send(200, EXPORT, "application/octet-stream", export)
            return self._send(400, "<title>WordPress &rsaquo; Error</title>")
        if path == "/" and "access_token" in q and MODE != "noprobe":
            if FIXED:
                return self._send(500, "<title>WordPress &rsaquo; Error</title>Unauthorized")
            return self._send(200, "<script>setTimeout(function(){window.opener.auth_callback();}, 6000);</script>" + CALLBACK)
        if path == "/":
            return self._send(200, "<title>Mock WordPress</title>")
        return self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
