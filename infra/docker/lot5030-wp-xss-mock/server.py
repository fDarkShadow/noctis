#!/usr/bin/env python3
"""WordPress emulation for the lot 5030 tests (2024 reflected XSS): readme files and the reflecting pages."""
import html
import os
import re
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote, urlparse

from mocklib import serve

VULN = os.environ.get("LOT5030_MODE", "patched") == "vuln"
PRODUCT = os.environ.get("MOCK_PRODUCT", "")
MODE = os.environ.get("MOCK_MODE", "")

SAMPLE = ("/wp-content/plugins/visualizer/vendor/phpoffice/phpspreadsheet/samples/Basic/"
          "45_Quadratic_equation_solver.php")

# product -> (slug, readme file, readme title, vulnerable version, patched version)
PRODUCTS = {
    "payu": ("payu-india", "readme.txt", "PayU CommercePro Plugin", "3.8.8", "3.8.9"),
    "postmash": ("postmash", "README.txt", "postMash - custom post order", "1.2.0", "1.3.0"),
    "sermons": ("advanced-sermons", "readme.txt", "Advanced Sermons", "3.2", "3.3"),
    "visualizer": ("visualizer", "readme.txt", "Visualizer: Tables and Charts Manager for WordPress #",
                   "3.10.5", "3.10.6"),
    "woosquare": ("woosquare", "readme.txt", "APIExperts Square for WooCommerce", "4.2.9", "4.3"),
}


def slashes(value):
    """WordPress adds slashes to request values."""
    return value.replace("\\", "\\\\").replace('"', '\\"').replace("'", "\\'")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain; charset=utf-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _page(self, body):
        self._send(200, f"<html><body>{body}</body></html>", "text/html; charset=UTF-8")

    def _route(self):
        """Path below the WordPress root, or None when nothing is installed there."""
        path = urlparse(self.path).path
        if MODE == "subdir":
            return path[len("/blog"):] if path.startswith("/blog/") else None
        return path

    def _readme(self, path):
        slug, readme, title, vuln_ver, fixed_ver = PRODUCTS[PRODUCT]
        if path != f"/wp-content/plugins/{slug}/{readme}":
            return None
        ver = vuln_ver if VULN else fixed_ver
        if MODE == "other":
            return f"=== Another Plugin ===\nStable tag: {vuln_ver}\n"
        if PRODUCT == "visualizer":
            return (f"=== {title} ===\nStable tag: trunk\n\n== Changelog ==\n\n"
                    f"##### [Version {ver}](https://example.invalid/compare) (2024-01-18)\n")
        return f"=== {title} ===\nStable tag: {ver}\n\n== Changelog ==\n\n= {ver} =\n"

    def do_GET(self):
        if MODE == "echo":
            return self._page(unquote(self.path))
        path = self._route()
        if PRODUCT not in PRODUCTS or path is None:
            return self._send(404, "Not found")
        readme = self._readme(path)
        if readme is not None:
            return self._send(200, readme)
        query = parse_qs(urlparse(self.path).query)
        if path == "/" and MODE not in ("other", "version"):
            if PRODUCT == "payu" and query.get("msg"):
                kind = slashes(query.get("type", [""])[0])
                if not VULN:
                    kind = html.escape(kind)
                return self._page(f'<div class="box {kind}-box">noctis</div>')
            if PRODUCT == "sermons" and query.get("post_type") == ["sermons"]:
                dates = slashes(query.get("sermon_dates", [""])[0])
                if not VULN:
                    dates = html.escape(re.sub(r"<[^>]*>", "", dates))
                return self._page('<input class="asp-filter-date" type="text" name="sermon_dates" '
                                  f'placeholder="Date Range" value="{dates}" autocomplete="off">')
        if path == "/":
            return self._page("home")
        self._send(404, "Not found")

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8", "replace")
        if MODE == "echo":
            return self._page(unquote(raw.replace("+", " ")))
        path = self._route()
        if path is None or MODE in ("other", "version"):
            return self._send(404, "Not found")
        form = parse_qs(raw)
        if PRODUCT == "postmash" and path == "/wp-content/plugins/postmash/saveList.php":
            sent = form.get("m", [""])[0]
            renamed = re.search(r'"renamed"\s*:\s*"((?:[^"\\]|\\.)*)"', sent)
            title = ""
            if renamed:
                value = renamed.group(1) if VULN else html.escape(renamed.group(1))
                title = f", post_title='{value}'"
            return self._send(200, "Update Pages: \nUPDATE wp_posts SET menu_order='1'"
                              f"{title}, post_status='publish' WHERE ID='0'\n", "text/html; charset=UTF-8")
        if PRODUCT == "visualizer" and VULN and path == SAMPLE and form.get("submit"):
            # stands in for the formula evaluation: only the char() chain of the formula builds the tag
            tag = "".join(chr(int(c)) for c in re.findall(r"char\((\d+)\)", form.get("A", [""])[0]))
            return self._page(f"<hr /><b>Roots:</b><br />-1{tag}1<br />")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
