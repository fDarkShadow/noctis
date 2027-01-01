#!/usr/bin/env python3
"""Mock for CVE-2025-22737, -22739, -22740, -22773 and -2290 (WordPress plugins).

LOT_PRODUCT picks the plugin, LOT_MODE vuln|patched. LOT_VARIANT covers the controls:
other (readme of another plugin), catchall (same answer for any path), public (lesson open to all),
learning_mode (Sensei Learning Mode locked-lesson notice),
version_only (no active behaviour), LOT_PREFIX installs WordPress in a sub-directory.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("LOT_MODE", "patched") == "vuln"
PRODUCT = os.environ.get("LOT_PRODUCT", "")
VARIANT = os.environ.get("LOT_VARIANT", "")
PREFIX = os.environ.get("LOT_PREFIX", "")

NONCE = "0123456789"
LESSON_TEXT = "This closing sentence is only for the students enrolled in the course."
BACKUP = "# BEGIN WordPress\nRewriteEngine On\nRewriteBase /\n# END WordPress\n"

# product: (slug, readme title, vulnerable "Stable tag", fixed "Stable tag")
PLUGINS = {
    "wptravelly": ("tour-booking-manager", "WordPress Tour & Travel Booking Plugin for WooCommerce - WpTravelly", "1.8.4", "1.8.5"),
    "learnpress": ("learnpress", "LearnPress - WordPress LMS Plugin", "4.2.7.5", "4.2.7.6"),
    "sensei": ("sensei-lms", "Sensei LMS - Online Courses, Quizzes, & Learning", "4.24.4", "4.24.5"),
    "htaccess": ("htaccess-file-editor", "Htaccess File Editor - Easily Edit, Backup, Restore .htaccess file", "1.0.19", "1.0.20"),
    "lifterlms": ("lifterlms", "LifterLMS - WP LMS for eLearning, Online Courses, & Quizzes", "8.0.0", "8.0.1"),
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
        self.wfile.write(data)

    def _route(self):
        url = urlsplit(self.path)
        if not url.path.startswith(PREFIX + "/"):
            return None, None
        return url.path[len(PREFIX):], parse_qs(url.query)

    def do_GET(self):
        path, query = self._route()
        if path is None:
            return self._send(404, "Not found")
        slug, title, old, new = PLUGINS[PRODUCT]
        if VARIANT == "catchall" and not path.endswith("readme.txt"):
            return self._send(200, BACKUP, "text/plain")
        if path == f"/wp-content/plugins/{slug}/readme.txt":
            if VARIANT == "other":
                title = "Another Plugin by Acme"
            version = old if VULN else new
            return self._send(200, f"=== {title} ===\nContributors: x\nStable tag: {version}\n", "text/plain")
        if PRODUCT == "htaccess" and path == "/wp-content/htaccess.backup":
            if VULN and VARIANT != "version_only":
                return self._send(200, BACKUP, "application/octet-stream")
            return self._send(403 if VULN else 404, "<!DOCTYPE html><title>Forbidden</title>")
        if PRODUCT == "sensei" and query.get("feed") == ["rss2"]:
            return self._send(200, self._feed(), "application/rss+xml; charset=UTF-8")
        if PRODUCT == "sensei" and query.get("lesson") == ["long"]:
            if VARIANT == "public":
                return self._send(200, f"<html><body><p>{LESSON_TEXT}</p></body></html>")
            if VARIANT == "learning_mode":
                return self._send(200, '<html><body><div class="sensei-course-theme__frame sensei-lms-notice '
                                  'sensei-course-theme-locked-lesson-notice">Locked.</div>'
                                  f'<a href="{PREFIX}/?course=c1">course</a></body></html>')
            return self._send(200, '<html><body><div class="sensei-message info">Please sign up for the '
                              f'<a href="{PREFIX}/?course=c1">course</a> before starting the lesson.</div></body></html>')
        if PRODUCT == "lifterlms" and path == "/":
            version = "8.0.1" if VULN else "8.0.2"
            return self._send(200, (
                f'<html><head><link href="{PREFIX}/wp-content/plugins/lifterlms/assets/vendor/webui-popover/jquery.webui-popover.min.css?ver=1.2.15">'
                + ("" if VARIANT == "noasset" else f'<link href="{PREFIX}/wp-content/plugins/lifterlms/assets/css/lifterlms.min.css?ver={version}">')
                + f'</head><body><script>window.llms.ajax_nonce = "{NONCE}";</script></body></html>'))
        if path == "/":
            return self._send(200, "<html><body>home</body></html>")
        return self._send(404, "Not found")

    def _feed(self):
        if VULN:
            content = f"\n<p>Intro of the lesson.</p>\n<p>{LESSON_TEXT}</p>\n"
        else:
            content = "Intro of the lesson. " + LESSON_TEXT
        host = self.headers.get("Host", "localhost")
        return ('<?xml version="1.0"?><rss><channel><link>http://' + host + PREFIX + '</link>\n<item><title>L</title>'
                f'<link>http://{host}{PREFIX}/?lesson=long</link>\n<description><![CDATA[]]></description>\n'
                f'<content:encoded><![CDATA[{content}]]></content:encoded>\n</item></channel></rss>')

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode(errors="replace")
        path, _ = self._route()
        if path != "/wp-admin/admin-ajax.php":
            return self._send(404, "Not found")
        form = parse_qs(body)
        action = form.get("action", [""])[0]
        if VARIANT == "catchall":
            return self._send(200, "")
        if PRODUCT == "wptravelly" and action == "ttbm_new_feature_save":
            if VULN and VARIANT != "version_only":
                return self._send(200, "")
            return self._send(200, '{"success":false,"data":"You do not have sufficient permissions to perform this action."}',
                              "application/json")
        if PRODUCT == "lifterlms" and action == "delete_access_plan":
            if form.get("_ajax_nonce") != [NONCE] or VARIANT == "version_only":
                return self._send(403, "-1")
            if VULN:
                return self._send(200, '{"code":"error","message":"There was a problem deleting your access plan, please try again."}',
                                  "application/json")
            return self._send(500, "<p>There has been a critical error on this website.</p>")
        return self._send(400, "0")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
