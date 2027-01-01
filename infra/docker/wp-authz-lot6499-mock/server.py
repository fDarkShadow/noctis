#!/usr/bin/env python3
"""Five WordPress plugins with missing access control (lot 6499).

LOT6499_VERSION: vuln | patched. LOT6499_MODE: "" | other | echo | subdir | readme (vulnerable readme.txt
while the probed endpoints refuse anonymous callers).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("LOT6499_VERSION", "patched") == "vuln"
MODE = os.environ.get("LOT6499_MODE", "")
OPEN = VULN and MODE != "readme"


def readme(title, stable, changelog):
    body = f"=== {title} ===\nContributors: noctis\nStable tag: {stable}\n\n== Changelog ==\n\n"
    return body + "".join(f"= {v} =\n* Release.\n\n" for v in changelog)


P = "/wp-content/plugins/"
READMES = {
    P + "jetpack-feedback-exporter/readme.txt": readme(
        "Plugin Name", "1.23" if VULN else "1.24", []) + "Export Jetpack Contact Form Feedback data to a csv file.\n",
    P + "wpgenealogy/README.txt": "\ufeff" + readme(
        "WP Genealogy - Your Family History Website", "0.1.9" if VULN else "0.2.0", []),
    P + "course-booking-system/readme.txt": readme("Course Booking System", "6.1" if VULN else "6.1.1", []),
    P + "wpbookit/README.txt": readme("WPBookit", "1.0.7" if VULN else "1.0.8", []),
    P + "stafflist/readme.txt": readme(
        "StaffList", "trunk", ([] if VULN else ["3.2.8"]) + ["3.2.7", "3.2.6", "2.8.1"]),
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ctype="text/html; charset=UTF-8", headers=()):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        for name, value in headers:
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(data)

    def _handle(self):
        length = int(self.headers.get("Content-Length") or 0)
        form = {k: v[0] for k, v in parse_qs(self.rfile.read(length).decode("latin-1"), keep_blank_values=True).items()}
        if MODE == "echo":
            return self._send(200, f"{self.command} {self.path} {form}")
        if MODE == "other":
            return self._send(404, "Not found")
        url = urlsplit(self.path)
        path = url.path
        if MODE == "subdir":
            if not path.startswith("/wordpress/"):
                return self._send(404, "Not found")
            path = path[len("/wordpress"):]
        query = {k: v[0] for k, v in parse_qs(url.query).items()}
        if path in READMES:
            return self._send(200, READMES[path], "text/plain; charset=UTF-8")
        if path == "/" and self.command == "POST" and OPEN and form.get("Export") == "Export" and "subject" in form:
            name = "".join(c for c in form["subject"] if c.isalnum())
            return self._send(200, "", "text/csv; charset=UTF-8", [
                ("Content-Description", "File Transfer"),
                ("Content-Disposition", f"attachment; filename={name}.csv"),
            ])
        if path == "/":
            return self._send(200, "<html><body>WordPress site</body></html>")
        if path == "/wp-admin/admin-ajax.php":
            return self._ajax({**query, **form})
        return self._send(404, "Not found")

    def _ajax(self, args):
        action = args.get("action")
        if action == "settings_get" and OPEN:
            return self._send(200, '{"configuration":{"general":{"pages":{"all":[],"wpgenealogy_page_id":""}}}}',
                              "application/json; charset=UTF-8")
        if action == "cbs_note":
            return self._send(200, "" if OPEN else "AJAX nonce is not valid.")
        if action == "wpb_ajax_get":
            if args.get("route_name") != "get_payment_gateways_list":
                body = '{"status":false,"message":"Route not found"}'
            elif OPEN:
                body = '{"recordsTotal":0,"recordsFiltered":0,"data":[]}'
            else:
                body = '{"status":false,"message":"You do not have permission to perform this action."}'
            return self._send(200, body, "application/json; charset=UTF-8")
        return self._send(400, "0")

    def do_GET(self):
        self._handle()

    def do_POST(self):
        self._handle()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
