#!/usr/bin/env python3
"""Five closed WordPress plugins (CVE-2025-23624 to 23626, 23628, 23629).

Serves each plugin's readme, and the GeoDigs forgot-password page (?gd_action=forgot-password).
vuln mode serves the last published release, patched mode a later number (none was ever published)
and escapes the GeoDigs URI parameter.
LOT_LAYOUT: "other" = another plugin's readme at the same paths, with the same version numbers;
"readme_only" = no GeoDigs page; "echo" = every other path echoes the decoded query unescaped.
LOT_BASE: WordPress installed in a subdirectory.
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

VULN = os.environ.get("LOT_MODE", "patched") == "vuln"
LAYOUT = os.environ.get("LOT_LAYOUT", "plugin")
BASE = os.environ.get("LOT_BASE", "")

# slug: (title, contributors, readme file, last release, later release)
PLUGINS = {
    "wpdevtool": ("WpDevTool", "micc83", "readme.txt", "0.1.1", "0.1.2"),
    "unique-ux": ("Unique UX", "awcode", "readme.txt", "0.9.2", "0.9.3"),
    "kumihimo": ("Kumihimo", "fu94ma", "README.txt", "1.0.2", "1.0.3"),
    "geodigs": ("Plugin Name", "NewMediaOne", "readme.txt", "3.4.1", "3.4.2"),
    "gallerio": ("Gallerio", "subhasis005", "readme.txt", "1.0.1", "1.0.2"),
}


def readme(slug):
    title, who, _, last, later = PLUGINS[slug]
    about = "GeoDigs connects you with clients." if slug == "geodigs" else "A plugin."
    if LAYOUT == "other":
        title, who, about = "Another Plugin", "someone", "A gallery."
    return (f"=== {title} ===\nContributors: {who}\nStable tag: {last if VULN else later}\n"
            f"\n{about}\n")


def forgot_password(uri):
    # WordPress adds slashes to request values; the fixed variant escapes them for HTML.
    value = uri.replace("\\", "\\\\").replace('"', '\\"')
    if not VULN:
        value = html.escape(value)
    return ('<html><body><div class="wrap">\n'
            f'<form action="{value}" id="gd-forgot-password-form" method="POST">\n'
            '<input type="text" id="gd-forgot-password-form-email" name="email">\n'
            '</form></div></body></html>')


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ctype="text/plain; charset=UTF-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        for slug, info in PLUGINS.items():
            if LAYOUT != "echo" and url.path == f"{BASE}/wp-content/plugins/{slug}/{info[2]}":
                return self._send(200, readme(slug))
        query = parse_qs(url.query)
        if (LAYOUT in ("plugin",) and url.path == f"{BASE}/"
                and query.get("gd_action") == ["forgot-password"]):
            return self._send(200, forgot_password(query.get("URI", [""])[0]), "text/html; charset=UTF-8")
        if LAYOUT == "echo":
            return self._send(200, f"<html><body>{unquote(url.query)}</body></html>", "text/html")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
