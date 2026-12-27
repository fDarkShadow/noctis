#!/usr/bin/env python3
# Mock of five WordPress plugins with cross-site scripting flaws: Tainacan (CVE-2024-34794), FV Player
# (CVE-2024-35631), Event Tickets with Ticket Scanner (CVE-2024-35652), Elementor Pro (CVE-2024-35656) and WPvivid
# Backup for MainWP (CVE-2024-35664). MOCK_PRODUCT picks one. MOCK_MODE: vuln, patched, other (another plugin's
# readme), escaped (affected release, scanner page escapes), noreadme (affected release, readme hidden), echo (page
# printing the raw query), asset (no readme, version only on the front page), libs (only bundled libraries there).
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

PRODUCT = os.environ.get("MOCK_PRODUCT", "tainacan")
MODE = os.environ.get("MOCK_MODE", "patched")
PREFIX = os.environ.get("MOCK_PREFIX", "")
# Set by the image: inventories override MOCK_MODE with the other modes on either image.
PATCHED_IMAGE = os.environ.get("MOCK_IMAGE", "patched") == "patched"

PLUGINS = {
    "tainacan": ("Tainacan", "0.21.3", "0.21.4"),
    "fv-wordpress-flowplayer": ("FV Flowplayer Video Player", "7.5.45.7212", "7.5.46.7212"),
    "event-tickets-with-ticket-scanner": ("Event Tickets with Ticket Scanner", "2.3.1", "2.3.2"),
    "elementor-pro": ("Elementor Pro", "3.21.2", "3.21.3"),
    "wpvivid-backup-mainwp": ("WPvivid Backup for MainWP", "0.9.32", "0.9.33"),
}
TITLE, VULN_VERSION, FIXED_VERSION = PLUGINS[PRODUCT]
VERSION = FIXED_VERSION if PATCHED_IMAGE else VULN_VERSION


def readme():
    if MODE == "other":
        return "=== Some Other Plugin ===\nStable tag: 1.0\n\n== Changelog ==\n\n= 1.0 =\n* First release\n"
    # FV Player ships "Stable tag: trunk": the version is only in the changelog headings.
    tag = "trunk" if PRODUCT == "fv-wordpress-flowplayer" else VERSION
    return f"=== {TITLE} ===\nStable tag: {tag}\n\n== Changelog ==\n\n= {VERSION} - 2024/01/02 =\n* Changes\n"


def front_page():
    base = f"{PREFIX}/wp-content/plugins/{PRODUCT}/assets"
    links = [f"{base}/lib/sticky/jquery.sticky.min.js?ver=1.0.4",
             f"{base}/lib/smartmenus/jquery.smartmenus.min.js?ver=1.0.1"]
    if MODE == "asset":
        links.append(f"{base}/css/frontend-lite.min.css?ver={VERSION}")
    return "<html><head>" + "".join(f"<script src='{u}'></script>" for u in links) + "</head><body>Home</body></html>"


def scanner_page(code):
    part = code.split("-")[-1]
    if MODE in ("escaped", "patched"):
        part = html.escape(part)
    return ('<h3>Ticket scanner</h3><div id="ticket_scanner_info_area"></div></center><div id="reader_output">'
            f'</div><div style="color:red;">#203 tiket number empty</div>{part}</div>')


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
        if MODE == "echo":
            return self._send(200, f"<html><body>{unquote(self.path)}</body></html>")
        if not url.path.startswith(PREFIX + "/"):
            return self._send(404, "Not found")
        path = url.path[len(PREFIX):]
        if path == f"/wp-content/plugins/{PRODUCT}/readme.txt" and MODE not in ("noreadme", "asset", "libs"):
            return self._send(200, readme(), "text/plain")
        if PRODUCT == "elementor-pro" and path == "/" and MODE in ("asset", "libs"):
            return self._send(200, front_page())
        if (PRODUCT == "event-tickets-with-ticket-scanner" and MODE != "other"
                and path == f"/wp-content/plugins/{PRODUCT}/ticket/index.php/scanner/"):
            return self._send(200, scanner_page(parse_qs(url.query).get("code", [""])[0]))
        return self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
