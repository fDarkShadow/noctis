#!/usr/bin/env python3
"""WordPress mock for the CVE-2024 tests of Jobify, WP Mailster, WP-NERD Toolkit, Sogrid and Woolook.

LOT4188_MODE: vuln | patched. LOT4188_PRODUCT: jobify | mailster | nerd | sogrid | woolook.
LOT4188_VARIANT: other (another product only) | catchall (same text for every request) |
noajax (affected version, actions blocked) | nobackup (plugin present, nothing listed) |
oldtitle (readme title of earlier releases).
"""
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("LOT4188_MODE", "patched") == "vuln"
PRODUCT = os.environ.get("LOT4188_PRODUCT", "")
VARIANT = os.environ.get("LOT4188_VARIANT", "")
BACKUP = "/wp-content/uploads/wpnerd_backup_20260101-0100/"
COPY = "/wp-content/uploads/2026/01/jobify_image_1767225600.jpg"
LICENSE = "WordPress - Web publishing software\n\nThis program is free software; GNU General Public License\n"


def readme(title, version):
    return f"=== {title} ===\nContributors: x\nStable tag: {version}\n\n== Description ==\n"


def files():
    """Static files of the installed product."""
    plugins = "/wp-content/plugins/"
    if PRODUCT == "jobify":
        ver = "4.2.3" if VULN else "4.3.0"
        return {"/wp-content/themes/jobify/style.css": f"/*\nTheme Name: Jobify\nVersion: {ver}\n*/\n"}
    if PRODUCT == "mailster":
        return {plugins + "wp-mailster/readme.txt": readme("WP Mailster", "1.8.16.0" if VULN else "1.8.17.0")}
    if PRODUCT == "sogrid":
        title = "Wordpress Post Grid Layouts with Pagination - Sogrid"
        if VARIANT == "oldtitle":
            title = "Sogrid - Wordpress Post Grid Layouts"
        return {plugins + "sogrid/readme.txt": readme(title, "1.5.6" if VULN else "1.5.7")}
    # WP-NERD Toolkit and Woolook have no fixed release: the clean host does not have the plugin.
    if not VULN:
        return {}
    if PRODUCT == "nerd":
        return {plugins + "wp-nerd-toolkit/readme.txt": readme("WP-NERD Toolkit", "4.4")}
    title = "Woolook - Woocommerce Blocks" if VARIANT == "oldtitle" else "Woocommerce Blocks - Woolook"
    return {plugins + "woolook/readme.txt": readme(title, "1.7.0")}


class Handler(BaseHTTPRequestHandler):
    server_version = "noctis-mock"
    sys_version = ""

    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain; charset=UTF-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        if VARIANT == "catchall":
            return self._send(200, LICENSE)
        if VARIANT == "other":
            if path.endswith(("readme.txt", "style.css")):
                return self._send(200, "=== Other Product ===\nTheme Name: Other\nVersion: 1.0\nStable tag: 1.0\n")
            return self._send(404, "Not found")
        if path in files():
            return self._send(200, files()[path])
        if PRODUCT == "nerd" and VULN and VARIANT != "nobackup":
            if path == "/wp-content/uploads/":
                return self._send(200, '<a href="wpnerd_backup_20260101-0100/">wpnerd_backup_20260101-0100/</a>', "text/html")
            if path == BACKUP + "db_backup.sql":
                return self._send(200, "CREATE TABLE `wp_options` (`option_id` bigint(20) NOT NULL);\n", "application/sql")
        if PRODUCT == "jobify" and VULN and path == COPY:
            return self._send(200, LICENSE, "image/jpeg")
        return self._send(404, "Not found")

    def do_POST(self):
        form = parse_qs(self.rfile.read(int(self.headers.get("Content-Length", 0))).decode())
        if VARIANT == "catchall":
            return self._send(200, LICENSE)
        if urlsplit(self.path).path != "/wp-admin/admin-ajax.php" or not VULN or VARIANT in ("other", "noajax"):
            return self._send(400, "0", "text/html; charset=UTF-8")
        action = form.get("action", [""])[0]
        if PRODUCT == "mailster" and action == "wpmst_pagination_request":
            url = form.get("currentUrl", [""])[0]
            paged = form.get("paged", ["0"])[0]
            return self._send(200, f"{url}&paged={paged}", "text/html; charset=UTF-8")
        if PRODUCT == "jobify" and action == "download_image" and form.get("radioValue") == ["../license.txt"]:
            host = self.headers.get("Host", "localhost")
            return self._send(200, f"http://{host}{COPY}", "text/html; charset=UTF-8")
        return self._send(400, "0", "text/html; charset=UTF-8")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
