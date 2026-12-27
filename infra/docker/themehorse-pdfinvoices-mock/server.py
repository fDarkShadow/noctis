#!/usr/bin/env python3
"""WordPress with one of: Mags, NewsCard, Meta News, Clean Retina (themes) or PDF-Rechnungsverwaltung (plugin).

PRODUCT picks the product, MOCK_MODE=vuln|patched. BEHAVIOR: "" | "catchall" (every included page shows the proof
markers) | "other" (another theme whose name only starts alike) | "nologin" (wrong accounts only).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

PRODUCT = os.environ.get("PRODUCT", "mags")
VULN = os.environ.get("MOCK_MODE", "patched") == "vuln"
BEHAVIOR = os.environ.get("BEHAVIOR", "")

# slug -> (name, last vulnerable, fixed, details page)
THEMES = {
    "mags": ("Mags", "1.1.6", "1.1.7", "mags-details"),
    "newscard": ("NewsCard", "1.3", "1.4", "newscard-details"),
    "meta-news": ("Meta News", "1.1.7", "1.1.8", "meta-news-details"),
    "clean-retina": ("Clean Retina", "3.0.6", "3.0.7", "clean-retina-details"),
}
PLUGIN = "pdf-rechnungsverwaltung"
OPML = '<?xml version="1.0"?>\n<opml version="1.0">\n<head><title>Links for Lab</title></head>\n</opml>\n'
USERS = {"noctis": "Noctis-mock-pw1"}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body="", ct="text/html; charset=UTF-8", headers=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for name, value in headers:
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _logged_in(self):
        return "wordpress_logged_in_abc=noctis" in self.headers.get("Cookie", "")

    def _section(self, value):
        """Theme "About" page: require_once sections/<value>.php, patched releases fall back to getting_started."""
        if BEHAVIOR == "catchall" or (VULN and value == "../sections/support"):
            return '<i class="dashicons dashicons-sos"></i>'
        return "<p>section</p>"

    def _include(self, value):
        """Plugin page: include views/<value>.php."""
        if BEHAVIOR == "catchall" or (VULN and value == "../../../../wp-links-opml"):
            return OPML
        return "<p>section</p>"

    def do_GET(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        if url.path == "/wp-login.php":
            return self._send(200, '<form id="loginform"><input type="submit" id="wp-submit"></form>')
        if PRODUCT in THEMES:
            name, last, fixed, page = THEMES[PRODUCT]
            if url.path == f"/wp-content/themes/{PRODUCT}/style.css":
                if BEHAVIOR == "other":
                    name += " Pro"
                return self._send(200, f"/*\nTheme Name: {name}\nVersion: {os.environ.get("THEME_VERSION") or (last if VULN else fixed)}\n*/\n", "text/css")
            if url.path == "/wp-admin/themes.php" and query.get("page") == [page]:
                if not self._logged_in():
                    return self._send(302, headers=[("Location", "/wp-login.php")])
                section = query.get("section", ["getting_started"])[0]
                return self._send(200, f'<div class="theme-info-wrapper">{self._section(section)}</div>')
        elif PRODUCT == PLUGIN:
            if url.path == f"/wp-content/plugins/{PLUGIN}/readme.txt":
                # served only by web servers that ignore the plugin's .htaccess
                if BEHAVIOR == "htaccess":
                    return self._send(403, "Forbidden")
                tag = "4.3" if VULN else "4.4"
                return self._send(200, f"=== PDF-Rechnungsverwaltung ===\nStable tag: {tag}\n", "text/plain")
            if url.path == "/" and query.get("pagename") == ["pdf_invoices"] and self._logged_in():
                action = query.get("action", ["index"])[0]
                page = '<h2>Rechnungen</h2><a href="/pdf_invoices?action=create">neu</a>'
                if action != "index":
                    page = self._include(action)
                return self._send(404, page)
        return self._send(404, "Not found")

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        form = parse_qs(self.rfile.read(length).decode())
        user = form.get("log", [""])[0]
        if urlsplit(self.path).path == "/wp-login.php" and USERS.get(user) == form.get("pwd", [""])[0]:
            return self._send(302, headers=[
                ("Set-Cookie", "wordpress_test_cookie=WP%20Cookie%20check; path=/"),
                ("Set-Cookie", "wordpress_abc=noctis%7C1%7Ct; path=/wp-admin; HttpOnly"),
                ("Set-Cookie", "wordpress_logged_in_abc=noctis%7C1%7Ct; path=/; HttpOnly"),
                ("Location", "/wp-admin/"),
            ])
        return self._send(200, '<div id="login_error">Error</div>')


if __name__ == "__main__":
    serve(Handler, HTTPServer)
