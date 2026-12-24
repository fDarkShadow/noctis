#!/usr/bin/env python3
"""Institute-of-Current-Students mock. Modes: vuln (page and record served behind the redirect), shell (page served, record query fails), patched (exit after redirect), nospace (Location without a space), warning (200 with the PHP header warning), subdir (vuln under /Institute-of-Current-Students), echo (reflects the query)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote
from mocklib import serve

MODE = os.environ.get("ICS_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8", headers=()):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for name, value in headers:
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path, _, query = self.path.partition("?")
        query = unquote(query)
        if MODE == "echo":
            return self._send(200, "<title>Institute of Current Students</title> welcomestudent logoutstudent " + query)
        prefix = "/Institute-of-Current-Students" if MODE == "subdir" else ""
        if path != prefix + "/mydetailsstudent.php":
            return self._send(404, "Not found")
        redirect = (("Location", "studentlogin"),)
        if MODE == "patched":
            return self._send(302, "", headers=redirect)
        row = ""
        if MODE in ("vuln", "subdir", "nospace", "warning") and "UNION SELECT" in query:
            parts = query.split("CONCAT('", 1)[1].split(")", 1)[0]
            row = "<td>First Name :</td><td>%s</td>" % "".join(p.strip(" '") for p in parts.split(","))
        body = ("<title>Institute of Current Students</title><a href=\"welcomestudent\">Home</a>"
                "<a href=\"logoutstudent\">Logout</a>" + row)
        if MODE == "warning":
            warning = "Warning: Cannot modify header information in /var/www/mydetailsstudent.php on line 5"
            return self._send(200, warning + body)
        if MODE == "nospace":
            self.wfile.write(("HTTP/1.0 302 Found\r\nLocation:studentlogin\r\n\r\n" + body).encode())
            return None
        self._send(302, body, headers=redirect)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
