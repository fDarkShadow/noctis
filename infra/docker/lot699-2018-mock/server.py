#!/usr/bin/env python3
"""Mock of Smartshop, Collectric CMU, Joomla Ek Rishta and PCViewer vt1000 (CVE-2018-25340/42/48/65/79).

L699_PRODUCT: smartshop | collectric | ekrishta | pcviewer. L699_MODE: vuln or patched.
L699_PREFIX: sub-directory. L699_VARIANT: other (another product), reflect (echoes the request),
tarpit (every reply is slow), manifest (injection fixed, affected version announced), catchall (passwd everywhere),
post (Collectric reads lang from the form body)."""
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

PRODUCT = os.environ.get("L699_PRODUCT", "smartshop")
MODE = os.environ.get("L699_MODE", "patched")
PREFIX = os.environ.get("L699_PREFIX", "")
VARIANT = os.environ.get("L699_VARIANT", "")
PASSWD = "root:x:0:0:root:/root:/bin/sh\n"
SLEEP = re.compile(r"' AND \(SELECT 1 FROM \(SELECT SLEEP\((\d)\)\)a\)")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def version_string(self):
        return "Cross Web Server" if PRODUCT == "pcviewer" and VARIANT != "other" else "Apache"

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _sleep(self, value):
        if VARIANT == "tarpit":
            time.sleep(5)
            return
        m = SLEEP.search(value)
        if m and MODE == "vuln" and VARIANT != "manifest":
            time.sleep(int(m.group(1)))

    def do_GET(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        if PRODUCT == "pcviewer":
            target = self.requestline.split(" ")[1]
            if VARIANT == "catchall":
                return self._send(200, PASSWD, "application/octet-stream")
            if target.startswith("../") and MODE == "vuln" and target.endswith("../etc/passwd"):
                return self._send(200, PASSWD, "application/octet-stream")
            return self._send(404, "Not found")
        if VARIANT == "other":
            return self._send(200 if url.path == "/" else 404, "<html><title>Another site</title>Welcome</html>")
        path = url.path[len(PREFIX):] if url.path.startswith(PREFIX) else None
        if PRODUCT == "smartshop" and path in ("/category.php", "/search.php"):
            value = query.get("id" if path == "/category.php" else "searched", [""])[0]
            name = "Phone"
            m = re.search(r"' UNION SELECT 1,CONCAT\(0x4e4f43,(\d+)\*(\d+)\),3,4,5-- -$", value)
            if m and MODE == "vuln" and VARIANT != "reflect":
                name = "NOC%d" % (int(m.group(1)) * int(m.group(2)))
            page = "<html><head><title>Smartshop</title></head><body>"
            if VARIANT == "reflect":
                page += value
            return self._send(200, page + '<span class="card-title">%s</span></body></html>' % name)
        if PRODUCT == "ekrishta":
            if path == "/administrator/components/com_ekrishta/ekrishta.xml":
                version = "2.10" if MODE == "vuln" else "3.0"
                return self._send(200, '<?xml version="1.0"?><extension type="component"><name>com_ekrishta</name>'
                                  "<version>%s</version></extension>" % version, "application/xml")
            if path == "/index.php" and query.get("option") == ["com_ekrishta"]:
                self._sleep(query.get("cid", [""])[0])
                return self._send(200, "<html><body>Profile</body></html>")
        if PRODUCT == "collectric" and url.path == "/":
            return self._send(200, "<html><head><title>Inloggning Collectric CMU</title></head><body>"
                              '<form method="post" action="index.php"><input name="username"><input name="password" '
                              'type="password"><select name="lang"><option>SWEDISH</option></select>'
                              '<input type="submit" name="submit" value="Logga in"></form></body></html>')
        self._send(404, "Not found")

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        form = parse_qs(self.rfile.read(length).decode("utf-8", "replace"))
        if PRODUCT == "collectric" and VARIANT != "other" and urlsplit(self.path).path == "/index.php":
            # the advisory: lang is read from the query string; L699_VARIANT=post: from the form
            source = form if VARIANT == "post" else parse_qs(urlsplit(self.path).query)
            self._sleep(source.get("lang", [""])[0])
            return self._send(200, "<html><body>Inloggningen misslyckades</body></html>")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
