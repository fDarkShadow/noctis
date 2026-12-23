#!/usr/bin/env python3
"""JooDatabase catalog: the vulnerable mode evaluates the injected cid[] comparison, the patched one quotes it."""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlparse
from mocklib import serve

MODE = os.environ.get("JOODB_MODE", "patched")
ROWS = "".join('<h3>Record %d</h3><p>%s</p>' % (i, "sample " * 20) for i in range(5))


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlparse(self.path)
        # "subdir": Joomla installed under /joomla with its manifest blocked
        if MODE == "subdir":
            if not url.path.startswith("/joomla/index.php"):
                return self._send(404, "Not found")
            url = url._replace(path="/index.php")
        if MODE == "other":
            return self._send(200, "<html>joodb " + ROWS + "</html>")
        if url.path == "/administrator/components/com_joodb/joodb.xml":
            version = "5.3" if MODE == "patched" else "3.2"
            return self._send(200, "<extension><name>joodb</name><version>%s</version></extension>" % version, "text/xml")
        query = parse_qs(url.query)
        if url.path != "/index.php" or query.get("option") != ["com_joodb"] or query.get("joobase") != ["1"]:
            return self._send(404, "Not found")
        cid = query.get("cid[]", [""])[0]
        rows = ""
        m = re.match(r"^0' OR (\d+)\*(\d+)='(\d+)$", cid)
        # "noquery": vulnerable release whose catalog returns nothing, so only the manifest can report it
        if MODE in ("vuln", "subdir") and m and int(m.group(1)) * int(m.group(2)) == int(m.group(3)):
            rows = ROWS
        self._send(200, '<html><link href="/media/joodb/css/joodb.css"><body>' + rows + "</body></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
