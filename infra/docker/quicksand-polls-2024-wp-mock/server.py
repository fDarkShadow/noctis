#!/usr/bin/env python3
"""Mock for five WordPress plugins (QSP_APP): quicksand, mobilemenu, stats, cppolls, popup.

QSP_MODE  vuln | patched
QSP_SITE  "" | other (a different plugin) | catchall (the same answer to everything)
          | nolog (stats: empty log) | noajax (mobilemenu: readme only) | trunk
QSP_DIR   WordPress sub-directory, e.g. /blog
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

VULN = os.environ.get("QSP_MODE", "patched") == "vuln"
APP = os.environ.get("QSP_APP", "quicksand")
SITE = os.environ.get("QSP_SITE", "")
DIR = os.environ.get("QSP_DIR", "")

APPS = {
    "quicksand": ("quicksand-jquery-post-filter", "Quicksand Post Filter jQuery Plugin", "3.1.1", "3.1.1"),
    "mobilemenu": ("mobile-menu", "WP Mobile Menu - The Mobile-Friendly Responsive Menu", "2.8.4.4", "2.8.5"),
    "stats": ("wp-stats-manager", "WP Visitor Statistics (Real Time Traffic)", "6.9.4", "6.9.5"),
    "cppolls": ("cp-polls", "Polls CP", "1.0.71", "1.0.72"),
    "popup": ("popup-builder", "Popup Builder - Create highly converting popups", "4.3.6", "4.3.7"),
}
SLUG, TITLE, OLD, NEW = APPS[APP]
VERSION = OLD if VULN else NEW
LOG = "\ufeff[2026-01-02 03:04:05] MySQL ERROR\n" + "=" * 62 + "\nSELECT 1\n\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain; charset=utf-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _catchall(self):
        if APP == "quicksand":
            self._send(200, '"Option Deleted"', "application/json")
        elif APP == "mobilemenu":
            self._send(200, '{"success":true}', "application/json")
        elif APP == "stats":
            self._send(200, LOG)
        else:
            self._send(200, "<html><body>Welcome</body></html>", "text/html")

    def _route(self):
        if not DIR:
            return urlsplit(self.path).path
        p = urlsplit(self.path).path
        return p[len(DIR):] if p.startswith(DIR + "/") else ""

    def do_GET(self):
        if SITE == "catchall":
            return self._catchall()
        path = self._route()
        base = "/wp-content/plugins/" + SLUG + "/"
        if SITE == "other":
            if path == base + "readme.txt":
                return self._send(200, "=== Another Plugin ===\nStable tag: 1.0.0\n")
            return self._send(404, "Not found")
        readme = base + ("README.txt" if APP == "cppolls" else "readme.txt")
        if path == readme and APP != "quicksand":
            tag = "trunk" if SITE == "trunk" else VERSION
            return self._send(200, f"=== {TITLE} ===\nStable tag: {tag}\n\n== Changelog ==\n\n= {VERSION} =\n* Release\n")
        if APP == "stats" and path == base + "log.txt":
            body = LOG if VULN and SITE != "nolog" else "\ufeff"
            if self.headers.get("Range") == "bytes=0-63":
                data = body.encode()[:64]
                self.send_response(206)
                self.send_header("Content-Type", "text/plain; charset=utf-8")
                self.send_header("Content-Range", f"bytes 0-{len(data) - 1}/{len(body.encode())}")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                return self.wfile.write(data)
            return self._send(200, body)
        self._send(404, "Not found")

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8", "replace")
        if SITE == "catchall":
            return self._catchall()
        if self._route() != "/wp-admin/admin-ajax.php":
            return self._send(404, "Not found")
        form = parse_qs(raw, keep_blank_values=True)
        action = form.get("action", [""])[0]
        if SITE not in ("other", "noajax"):
            if APP == "quicksand" and VULN and action == "quicksanddelete":
                return self._send(200, '"Option Deleted"', "application/json")
            if APP == "mobilemenu" and action == "save_menu_item_icon":
                if VULN and "menu_item_id" in form:
                    return self._send(200, '{"success":true}', "application/json")
                return self._send(200, "0", "text/html")
        self._send(400, "0", "text/html")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
