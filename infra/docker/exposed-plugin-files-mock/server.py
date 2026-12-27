#!/usr/bin/env python3
"""Mock of the WordPress plugins of CVE lot 5365 (WP_PRODUCT picks one).

WP_MODE: "" the plugin, "other" a WordPress without it, "subdir" under /wordpress,
"versiononly" readme without the exposed file / action, "headeronly" a log with no entry,
"catchall" every log, CSV and admin-ajax request answers as if exposed.
"""
import os
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("WP_MOCK_MODE", "patched") == "vuln"
PRODUCT = os.environ.get("WP_PRODUCT", "")
MODE = os.environ.get("WP_MODE", "")

# slug, readme name, title, vulnerable version, fixed version, Stable tag is "trunk"
PLUGINS = {
    "usr": ("user-spam-remover", "readme.txt", "User Spam Remover", "1.0", "1.1", True),
    "cfe": ("contact-form-to-email", "README.txt", "Contact Form Email", "1.3.44", "1.3.45", True),
    "es": ("email-subscribers", "readme.txt",
           " Icegram Express \u2013 Email Marketing, Newsletters and Automation for WordPress & WooCommerce",
           "5.7.13", "5.7.14", False),
    "sg": ("slideshow-gallery", "readme.txt", "Slideshow Gallery LITE", "1.8", "1.8.1", False),
    "rc": ("restrict-content", "readme.txt", "Membership Plugin - Restrict Content", "3.2.8", "3.2.9", False),
}

ACTIVITY_LOG = ("2024-03-01T10:00:00+0000 New user added with ID: 2, login: noctis-mock on blog: Mock\n"
                "2024-03-02T10:00:00+0000 Removed 1 unused user account older than 10 days.\n")
REPORT = '"Submission ID","Form","Email","fieldname2",\n"1","Form 1","visitor@example.invalid","mock",\n'
SLIDESHOW_HEADER = "*** Slideshow Log File *** \r\n\r\n"
SLIDESHOW_LOG = SLIDESHOW_HEADER + "[2024-03-01 10:00:00] <pre>mock error</pre>\n"


def readme():
    slug, _, title, old, new, trunk = PLUGINS[PRODUCT]
    version = old if VULN else new
    tag = "trunk" if trunk else version
    return (f"=== {title} ===\nRequires at least: 3.9\nStable tag: {tag}\n\n== Description ==\n\nMock.\n\n"
            f"== Changelog ==\n\n= {version} =\n* Change\n\n= 0.9 =\n* Older\n")


def exposed(path, query):
    """(status, content type, body) of the exposed file or action, or None."""
    catch = MODE == "catchall"
    if PRODUCT == "usr" and path.startswith("/wp-content/plugins/user-spam-remover/log/"):
        if catch or (VULN and path.endswith("/userspamremover.log")):
            return 200, "text/plain", ACTIVITY_LOG
    if PRODUCT == "cfe" and path.startswith("/wp-content/uploads/") and path.endswith(".csv"):
        # the report of two days ago, in the plugin's <name>_<mm_dd_yy>.csv form
        day = time.strftime("%m_%d_%y", time.gmtime(time.time() - 2 * 86400))
        if catch or (VULN and path == f"/wp-content/uploads/Form-1_{day}.csv"):
            return 200, "text/csv", REPORT
    if PRODUCT == "sg" and path.startswith("/wp-content/plugins/slideshow-gallery/slideshow"):
        if MODE == "headeronly" and path.endswith("/slideshow.log"):
            return 200, "text/plain", SLIDESHOW_HEADER
        if catch or (VULN and path.endswith("/slideshow.log")):
            return 200, "text/plain", SLIDESHOW_LOG
    if PRODUCT == "es" and path == "/wp-admin/admin-ajax.php":
        action = parse_qs(query).get("action", [""])[0]
        if catch or (VULN and action == "ig_es_trigger_workflow_queue_processing"):
            return 200, "text/html", "0"
        return 400, "text/html", "0"
    return None


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct + "; charset=UTF-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        path = url.path
        if MODE == "subdir":
            if not path.startswith("/wordpress/"):
                return self._send(404, "Not found")
            path = path[len("/wordpress"):]
        if PRODUCT not in PLUGINS or MODE == "other":
            return self._send(404, "Not found")
        slug, name = PLUGINS[PRODUCT][0], PLUGINS[PRODUCT][1]
        if path == f"/wp-content/plugins/{slug}/{name}":
            return self._send(200, readme())
        if MODE != "versiononly":
            hit = exposed(path, url.query)
            if hit:
                return self._send(hit[0], hit[2], hit[1])
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
