#!/usr/bin/env python3
"""FooSun DotNetCMS user/City_ajax.aspx: CityId inside a quoted SQL Server string."""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("DOTNETCMS_MODE", "patched")
UNION = re.compile(r"^[^']*' UNION SELECT 'nct'\+CAST\((\d+)\*(\d+) AS varchar\(12\)\)\+'sql','1'-- ?$")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        city = parse_qs(url.query).get("CityId", [""])[0]
        if MODE == "echo":
            # catch-all page that reflects the request without running it
            return self._send(200, '<select id="City" name="City">' + city + "</select>")
        if url.path.lower() != "/user/city_ajax.aspx":
            return self._send(404, "Not Found")
        options = ""
        m = UNION.match(city)
        if m and MODE == "vuln":
            options = '<option value="1">nct%dsql</option>' % (int(m.group(1)) * int(m.group(2)))
        self._send(200, '<select id="City" name="City" style="width:184px" >' + options + "</select>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
