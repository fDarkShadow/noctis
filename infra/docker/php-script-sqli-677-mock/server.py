#!/usr/bin/env python3
"""Mock of old PHP scripts with time-based SQL injections (lot 677).

APP         easyrooms | bizdir | haber
MODE        vuln      an unescaped SLEEP runs
            patched   the value is escaped, nothing runs
            slow      patched, every POST takes 5 seconds
            other     an unrelated site on which every SLEEP delays the reply
PREFIX      directory the script lives under
"""
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

APP = os.environ.get("APP", "easyrooms")
MODE = os.environ.get("MODE", "patched")
PREFIX = os.environ.get("PREFIX", "")
HOME = {
    "easyrooms": '<html><title>Inout EasyRooms</title><a href="search/searchdetailed">Search</a></html>',
    "bizdir": '<html><title>Business Directory</title>Powered by <a href="http://www.netartmedia.net">NetArtMedia</a></html>',
    "haber": '<html><title>Haber Sitesi</title>Yazilim: Jettweb</html>',
}
LOGIN = ('<html><form method="post" action="admingiris.php"><input type="text" name="kadi">'
         '<input type="password" name="sifre"><input type="submit" name="giris" value="Giris"></form></html>')
# Parameter -> True when the query quotes it.
EASYROOMS = {"search/rentals": {"guests": True},
             "search/searchdetailed": {"location": True, "property1": False}}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _page(self):
        path = urlsplit(self.path).path
        return path[len(PREFIX) + 1:] if path.startswith(PREFIX + "/") else None

    def do_GET(self):
        page = self._page()
        if MODE == "other":
            return self._send(200, "<html>Welcome</html>")
        if page in ("", "index.php"):
            return self._send(200, HOME[APP])
        if APP == "haber" and page == "yonetim/admingiris.php":
            return self._send(200, LOGIN)
        self._send(404, "Not found")

    def do_POST(self):
        form = parse_qs(self.rfile.read(int(self.headers.get("Content-Length", 0))).decode())
        page = self._page()
        sinks = {}
        if APP == "easyrooms":
            sinks = EASYROOMS.get(page, {})
        elif APP == "bizdir" and page == "USERS/loginaction.php":
            sinks = {"Email": True}
        elif APP == "haber" and page == "yonetim/admingiris.php" and "giris" in form and "sifre" in form:
            sinks = {"kadi": True}
        if MODE == "slow":
            time.sleep(5)
        for name, values in form.items():
            match = re.search(r"SLEEP\((\d+)\)", values[0])
            if not match:
                continue
            quoted = "'" in values[0]
            if MODE == "other" or (MODE == "vuln" and sinks.get(name) == quoted):
                time.sleep(min(int(match[1]), 5))
        if not sinks and MODE != "other":
            return self._send(404, "Not found")
        self._send(200, "<html>No result</html>")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
