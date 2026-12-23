#!/usr/bin/env python3
"""VikAppointments guest tasks (CVE-2026-145201, CVE-2026-151959). VAP_MODE: vuln (1.2.24), patched (1.2.25,
redirects), nopage (1.2.24 without any public booking page), refused (1.2.24 behind a filter that answers
403 to every task) or other (another plugin under the same path)."""
import os
from urllib.parse import parse_qs, urlsplit
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from mocklib import serve

MODE = os.environ.get("VAP_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain; charset=utf-8", headers=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for k, v in headers:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parts = urlsplit(self.path)
        query = parse_qs(parts.query)
        if parts.path == "/wp-content/plugins/vikappointments/readme.txt":
            title = "Other Booking" if MODE == "other" else "VikAppointments Services Booking Calendar"
            version = "1.2.25" if MODE == "patched" else "1.2.24"
            return self._send(200, "=== %s ===\r\nStable tag: %s\r\n" % (title, version))
        if parts.path == "/" and query.get("rest_route") == ["/wp/v2/pages"] and MODE != "nopage":
            form = '<input type=\\"hidden\\" id=\\"vikwp_nonce\\" name=\\"vikwp_nonce\\" value=\\"0123456789\\" \\/>'
            return self._send(200, '[{"content":{"rendered":"' + form + '"}}]', "application/json")
        if parts.path == "/":
            return self._send(200, "<html><body>Home</body></html>", "text/html")
        self._send(404, "Not Found")

    def do_POST(self):
        parts = urlsplit(self.path)
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("latin-1")
        form = parse_qs(raw)
        value = lambda name: form.get(name, [""])[0]
        if parts.path != "/wp-admin/admin-ajax.php":
            return self._send(404, "Not Found")
        if MODE == "refused":
            return self._send(403, "Forbidden")
        if MODE == "patched" or value("option") != "other":
            return self._send(303, "", headers=[("Location", "index.php")])
        if value("vikwp_nonce") != "0123456789":
            return self._send(403, "The security token is invalid")
        if value("task") == "export.download":
            head = 'Name,Country,State,City,Address,"ZIP Code",Latitude,Longitude,Employee\n'
            injected = value("import_args[id_employee]")
            if "CONCAT(0x6e6f63746973,1337*3)" in injected and injected.startswith("-1 UNION SELECT"):
                head += "noctis4011,Aland,Armavir,4,5,6,7.00000000,8.00000000,9\n"
            return self._send(200, head, "text/html; charset=UTF-8")
        self._send(400, "Bad Request")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
