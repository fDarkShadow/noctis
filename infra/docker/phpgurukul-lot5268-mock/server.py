#!/usr/bin/env python3
"""Four PHPGurukul applications (LAB_APP=trms|mcgs|omrs|odms).

LAB_MODE: vuln (search text echoed raw / login-gated search pages present), patched (echo escaped /
search pages absent), other (another application), catchall (every path answers with the brand).
LAB_PREFIX: install folder.
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs

from mocklib import serve

APP = os.environ.get("LAB_APP", "trms")
MODE = os.environ.get("LAB_MODE", "patched")
PREFIX = os.environ.get("LAB_PREFIX", "")

TITLES = {
    "trms": "Teachers Record Management System",
    "mcgs": "Medical Card Generations System",
    "omrs": "Online Marriage Registration System",
    "odms": "Online DJ Booking Management System",
}
FORMS = {
    "/listed-teachers.php": ("trms", "<h2>Search Teacher by Name or Subject</h2>"
                             "<form method=post action=search-result.php><input name=searchinput></form>"),
    "/download-medical-cards.php": ("mcgs", "<h3>View Medical Card Details</h3>"
                                    "<form method=post><input name=searchdata "
                                    "placeholder=\"Search by Reference Number\"><button name=search>Search</button></form>"),
}
SEARCHES = {"trms": ("/search-result.php", "searchinput"), "mcgs": ("/download-medical-cards.php", "searchdata")}
GATED = {"omrs": ["/user/search.php"], "odms": ["/admin/user-search.php", "/admin/booking-search.php"]}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body="", location=None):
        data = body.encode()
        self.send_response(code)
        if location:
            self.send_header("Location", location)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _page(self, content=""):
        title = "Acme Intranet" if MODE == "other" else TITLES[APP]
        self._send(200, "<html><head><title>%s</title></head><body><h1>%s</h1>%s</body></html>"
                   % (title, title, content))

    def _path(self):
        path = self.path.split("?")[0]
        if not path.startswith(PREFIX + "/"):
            return None
        return path[len(PREFIX):]

    def do_GET(self):
        if MODE == "catchall":
            return self._page()
        path = self._path()
        if path in ("/", "/index.php", "/admin/login.php", "/user/login.php"):
            return self._page("<form method=post><input name=username></form>")
        if path in FORMS and FORMS[path][0] == APP:
            return self._page(FORMS[path][1])
        if path in GATED.get(APP, []) and MODE != "patched":
            return self._send(302, location="logout.php")
        self._send(404, "Not Found")

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("latin-1")
        path = self._path()
        search, field = SEARCHES.get(APP, (None, None))
        if MODE == "catchall":
            return self._page()
        if path != search:
            return self.do_GET()
        value = parse_qs(raw).get(field, [""])[0]
        if MODE == "patched":
            value = html.escape(value)
        self._page("<h4 align=center>Result against \"%s\" keyword </h4>" % value)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
