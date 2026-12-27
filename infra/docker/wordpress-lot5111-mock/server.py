#!/usr/bin/env python3
# Mock of the WordPress plugins of CVE-2024-52459 (Chameleoni Jobs), -52460 (AtaraPay), -52461 (Infinite Slider),
# -52462 (WP e-Commerce Style Email) and -52463 (Post By Email). MOCK_PRODUCT picks one.
# MOCK_MODE: vuln, patched, other (another product's readme), noreadme (form flaw present, version file blocked),
# norest (REST closed, jobs page on the home page), escaped (affected release, job title escaped),
# echo (page printing the query raw, product absent).
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

PRODUCT = os.environ.get("MOCK_PRODUCT", "cj")
MODE = os.environ.get("MOCK_MODE", "patched")
PREFIX = os.environ.get("MOCK_PREFIX", "")
# Set by the image: inventories override MOCK_MODE with the other modes on either image.
PATCHED_IMAGE = os.environ.get("MOCK_IMAGE", "patched") == "patched"

PRODUCTS = {
    # key: (slug, readme file, readme header, affected version, later version)
    "cj": ("chameleon-jobs", "readme.txt", "=== Chameleoni Jobs ===", "2.5.4", "2.5.6"),
    "ap": ("atarapay-woocommerce", "readme.txt", "=== Plugin Name ===\nContributors: tosinbot, atarapay", "2.0.13", "2.0.14"),
    "is": ("infinite-slider", "README.txt", "=== Infinite Slider ===", "2.0.1", "2.0.2"),
    "se": ("wp-e-commerce-style-email", "readme.txt", "=== WP e-Commerce Style Email ===", "0.6.2", "0.6.3"),
    "pe": ("post-by-email", "readme.txt", "=== Post By Email ===", "1.0.4b", "1.0.5"),
}
SLUG, README, HEADER, VULN_VERSION, FIXED_VERSION = PRODUCTS[PRODUCT]
VERSION = FIXED_VERSION if PATCHED_IMAGE else VULN_VERSION
VERSION_FILE = f"/wp-content/plugins/{SLUG}/{README}"


def version_file():
    if MODE == "other":
        return "=== Some Other Plugin ===\nStable tag: 0.1\n\n== Changelog ==\n\n= 0.1 =\n* First release\n"
    stable = "trunk" if PRODUCT == "pe" else VERSION
    return f"{HEADER}\nStable tag: {stable}\n\n== Changelog ==\n\n= {VERSION} =\n* Changes\n"


def form_page(title):
    # WordPress adds a backslash before quotes in the request values.
    title = title.replace('"', '\\"')
    if MODE in ("escaped", "patched"):
        title = html.escape(title)
    if MODE == "echo":
        return f"<html><body>You asked for {title}</body></html>"
    return (f'<html><body><div class="application-edit front-end-edit"><h3 id="apply_head">Apply for position: {title}</h3>'
            f'<input type="hidden" value="{title}" id="job_title" name="job_title"></div></body></html>')


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        path = unquote(url.path)
        if not path.startswith(PREFIX + "/"):
            return self._send(404, "Not found")
        path = path[len(PREFIX):]
        if path == VERSION_FILE and MODE not in ("noreadme", "norest", "echo"):
            return self._send(200, version_file(), "text/plain")
        query = parse_qs(url.query)
        jobs_path = "/" if MODE == "norest" else "/jobs/"
        if PRODUCT == "cj" and path == "/" and "rest_route" in query:
            if MODE in ("norest", "other", "echo"):
                return self._send(401, '{"code":"rest_cannot_access"}', "application/json")
            link = f"http://wordpress.example{PREFIX}{jobs_path}".replace("/", "\\/")
            return self._send(200, f'[{{"link":"{link}"}}]', "application/json")
        if PRODUCT == "cj" and path in (jobs_path, "/") and query.get("task") == ["register_apply"]:
            if path != jobs_path and MODE != "echo":
                return self._send(200, "<html><body>Home</body></html>")
            return self._send(200, form_page(query.get("job_title", [""])[0]))
        if path == "/":
            return self._send(200, "<html><body>Home</body></html>")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
