#!/usr/bin/env python3
"""Mock for the Zoo (Joomla), Nikstore Core and Total Donations 2026 feeds.

LOT142_APP  zoo | nikstore | totaldonations
LOT142_MODE vuln | patched
LOT142_VARIANT  "" | noversion (WordPress plugin without readme) | nosqli (ZOO, item picker does not
            leak the database error) | nomanifest (ZOO manifest blocked) | hotlink (home page links the
            Nikstore asset of another site) | echo (answers every path by echoing the request)
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

APP = os.environ.get("LOT142_APP", "zoo")
VULN = os.environ.get("LOT142_MODE", "patched") == "vuln"
VARIANT = os.environ.get("LOT142_VARIANT", "")

ZOO_XML = """<?xml version="1.0" encoding="utf-8"?>
<extension type="component" version="3.2" method="upgrade">
    <name>com_zoo</name>
    <author>YOOtheme</author>
    <version>%s</version>
</extension>
"""
NIKSTORE = "/wp-content/plugins/nikstore-core/"
DONATIONS = "/wp-content/plugins/totaldonations/"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        if VARIANT == "echo":
            self._send(200, "<html><body>You asked for %s</body></html>" % unquote(self.path))
        elif APP == "zoo":
            self.zoo(url)
        elif APP == "nikstore":
            self.nikstore(url.path)
        else:
            self.donations(url.path)

    def zoo(self, url):
        if url.path == "/" :
            return self._send(200, '<html><meta name="generator" content="Joomla! - Open Source Content Management"></html>')
        if url.path == "/administrator/components/com_zoo/zoo.xml" and VARIANT != "nomanifest":
            return self._send(200, ZOO_XML % ("4.1.45" if VULN else "4.1.64"), "application/xml")
        q = parse_qs(url.query)
        if url.path == "/index.php" and q.get("option") == ["com_zoo"] and q.get("task") == ["element"]:
            if q.get("app_id") != ["2"]:
                return self._send(404, "<h1>404 - Application not found</h1>")
            m = re.search(r'" OR EXTRACTVALUE\(1,CONCAT\(0x7e,(\d+)\*(\d+)\)\)', q.get("filter_type", [""])[0])
            if VULN and VARIANT != "nosqli" and m:
                product = int(m.group(1)) * int(m.group(2))
                return self._send(500, "<title>1105 - XPATH syntax error: &#039;~%d&#039;</title>" % product)
            return self._send(200, "<table class=\"list stripe\"><tr><td>No items</td></tr></table>")
        self._send(404, "Not found")

    def nikstore(self, path):
        if path == NIKSTORE + "assets/css/main.css":
            return self._send(200, ".nikstore{color:#000}", "text/css")
        if path == "/" and VARIANT == "hotlink":
            return self._send(200, '<html><link href="https://cdn.example%sassets/css/x.css"></html>' % NIKSTORE)
        if path == "/":
            return self._send(200, '<html><link rel="stylesheet" href="%sassets/css/main.css?ver=6.5">'
                                   '<body>shop</body></html>' % NIKSTORE)
        if path == NIKSTORE + "readme.txt" and VARIANT not in ("noversion", "hotlink"):
            return self._send(200, "=== Nikstore Core ===\nStable tag: %s\n" % ("1.5" if VULN else "1.6"), "text/plain")
        self._send(404, "Not found")

    def donations(self, path):
        if path == DONATIONS + "css/mg_progress-bar.css":
            return self._send(200, "p.progress-bar-text{margin-bottom:1.5em}.progress{overflow:hidden}"
                                   ".mg_percentage{word-wrap:normal}", "text/css")
        if path == DONATIONS + "readme.txt" and VARIANT != "noversion":
            return self._send(200, "=== Total Donations ===\nStable tag: %s\n" % ("2.0.5" if VULN else "2.0.6"),
                              "text/plain")
        self._send(404, "Not found")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
