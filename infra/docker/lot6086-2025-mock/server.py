#!/usr/bin/env python3
"""WordPress plugins of CVE-2025-23724 to 23728.

L6086_PRODUCT picks the plugin (university, accessibility, az, comparepress, aumenu), L6086_PREFIX the
WordPress sub-directory. The vulnerable mode prints the request parameter with tags untouched and announces
an affected release; the patched mode escapes it and announces a later one. L6086_NO_SINK=1 hides the
reflecting page (version fallback only).
L6086_RESULTS_PAGE=1 answers a ComparePress search with its results page and no widget. L6086_OLD_README=1 keeps the affected readme on a patched page.
L6086_OTHER=1 is another plugin under the same path with the same release numbers. L6086_CATCH_ALL=1 is
another server that echoes the decoded query on every path.
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, unquote_plus, urlsplit

from mocklib import serve

VULN_MODE = os.environ.get("L6086_MODE", "patched") == "vuln"
PRODUCT = os.environ.get("L6086_PRODUCT", "university")
PREFIX = os.environ.get("L6086_PREFIX", "")
NO_SINK = os.environ.get("L6086_NO_SINK") == "1"
OLD_README = os.environ.get("L6086_OLD_README") == "1"
OTHER = os.environ.get("L6086_OTHER") == "1"
CATCH_ALL = os.environ.get("L6086_CATCH_ALL") == "1"
RESULTS_PAGE = os.environ.get("L6086_RESULTS_PAGE") == "1"

# slug, readme file, readme head, affected (stable tag, changelog), later (stable tag, changelog)
SLUG, README, HEAD, AFFECTED, LATER = {
    "university": ("university-quizzes-online", "readme.txt",
                   "===  University quizzes online ===\nContributors: oleksandr87\n", ("1.4", "1.0"), ("1.5", "1.5")),
    "accessibility": ("accessibility-task-manager", "readme.txt",
                      "=== Accessibility Task Manager ===\nContributors: pshikli\n", ("1.1", "1.2.1"), ("1.3", "1.3")),
    "az": ("az-content-finder", "README.txt",
           "=== Plugin Name ===\nContributors: antonzaroutski\n", ("4.3", "1.0"), ("4.4", "1.1")),
    "comparepress": ("comparepress", "readme.txt",
                     "\ufeff=== ComparePress ===\nContributors: TheBlogHouse\n", ("2.0.8", "2.0.8"), ("2.0.9", "2.0.9")),
    "aumenu": ("aumenu", "readme.txt",
               "=== AuMenu ===\nContributors: Hyper\n", ("1.1.5", "1.1.5"), ("1.1.6", "1.1.6")),
}[PRODUCT]


def shown(value):
    return value if VULN_MODE else html.escape(value)


def readme():
    stable, log = AFFECTED if VULN_MODE or OLD_README else LATER
    head = "=== Some Other Plugin ===\nContributors: someone\n" if OTHER else HEAD
    body = "\nA simple AZ Content Finder plugin.\n" if PRODUCT == "az" and not OTHER else "\n"
    return f"{head}Stable tag: {stable}\n{body}\n== Changelog ==\n\n= {log} =\n* Fixes.\n"


def widget(params):
    # WordPress adds slashes to $_GET; a slash does not escape anything in HTML.
    game = params.get("game", "").replace("\\", "\\\\").replace('"', '\\"')
    return ('<div id="CP_games_search_widget"><input type="text" name="game" id="game" value="'
            + (shown(game) if game else "Search Games...") + '" /></div>')


def results_page(params):
    # ComparePress replaces the whole page; WordPress curls the quotes around the title.
    game = params.get("game", "")
    if not game:
        return ""
    game = game.replace("\\", "\\\\").replace('"', '\\"')
    return ('<div id="CP_games_results"><div id="handset_detail"><h2 class=\'title\'>Results for &#8220;'
            + shown(game).replace('"', "&#8221;") + "&#8221; on </h2></div></div>")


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

    def do_GET(self):
        url = urlsplit(self.path)
        params = dict(parse_qsl(url.query))
        base = PREFIX + "/wp-content/plugins/" + SLUG
        sink = not (NO_SINK or OTHER)
        if CATCH_ALL:
            self._send(200, "<html><body>You asked for " + unquote_plus(url.query) + "</body></html>")
        elif url.path == PREFIX + "/":
            page = results_page if RESULTS_PAGE else widget
            extra = page(params) if PRODUCT == "comparepress" and sink else ""
            self._send(200, "<html><body><h1>Blog</h1>" + extra + "</body></html>")
        elif url.path == base + "/images/beer_default.php" and PRODUCT == "aumenu" and sink:
            color = "#" + shown(params.get("c", "ffffff"))
            self._send(200, '<?xml version="1.0" encoding="utf-8"?>\n<svg version="1.1" viewBox="0 0 37.1 66.5">'
                       f'\n<path fill="{color}" d="M0,0"/>\n</svg>\n', "image/svg+xml")
        elif url.path == base + "/" + README:
            self._send(200, readme(), "text/plain")
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
