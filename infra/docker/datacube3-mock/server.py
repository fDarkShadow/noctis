#!/usr/bin/env python3
# F-logic DataCube3 web interface (CVE-2024-25833, CVE-2024-34852).
# /admin/transceiver_schedule.php: vuln answers 302 to login.php followed by the whole page, as in the advisory
# captures (DATACUBE_VARIANT noform: a page without the upload field, direct: 200, catchall: every path answers 200),
# patched redirects with an empty body.
# DATACUBE_MODE: vuln runs the query of /admin/exec.php, patched sends the caller back to the login page.
# DATACUBE_VARIANT: other = another device whose page runs the same query (must not be reported);
# echo = a DataCube login page whose exec.php only reflects the statement.
import os
import re
from html import escape
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

MODE = os.environ.get("DATACUBE_MODE", "patched")
VARIANT = os.environ.get("DATACUBE_VARIANT", "")
NAME = "Network Camera" if VARIANT == "other" else "DataCube3"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def reply(self, code, body, headers=()):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=UTF-8")
        self.send_header("Content-Length", str(len(data)))
        for name, value in headers:
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        if url.path == "/":
            return self.reply(200, f"<html><head><title>{NAME}</title></head><body><h1>{NAME}</h1><form></form></body></html>")
        if VARIANT == "catchall":
            return self.reply(200, f"<html><title>{NAME}</title></html>")
        if url.path == "/admin/transceiver_schedule.php":
            if MODE != "vuln":
                return self.reply(302, "", [("Location", "login.php")])
            form = "" if VARIANT == "noform" else '<input type="file" name="upload_file">'
            page = f'<!DOCTYPE html><html><body><form method="post" enctype="multipart/form-data">{form}</form>' + "<!-- schedule -->" * 200 + "</body></html>"
            if VARIANT == "direct":
                return self.reply(200, page)
            return self.reply(302, page, [("Location", "login.php")])
        if url.path != "/admin/exec.php":
            return self.reply(404, "Not found")
        if MODE != "vuln":
            return self.reply(302, "", [("Location", "/")])
        query = parse_qs(url.query).get("query", [""])[0]
        match = re.fullmatch(r"SELECT '(\w+)'\|\|\((\d+)\*(\d+)\)", query)
        if VARIANT == "echo" or not match:
            return self.reply(200, f"<p>{escape(query)}</p>")
        value = match[1] + str(int(match[2]) * int(match[3]))
        self.reply(200, f"<h3>SQL</h3><table><tr><th>key0</th></tr><tr><td>{value}</td></tr></table>")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
