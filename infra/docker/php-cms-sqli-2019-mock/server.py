#!/usr/bin/env python3
"""Three unauthenticated SQL injections published in 2019, one product per APP value.

APP        eitube | listinghub | jhotel
SQL_MODE   vuln (the injected SELECT is evaluated) | patched (input bound: only echoed back)
SQL_PREFIX directory the application lives under (default "")
SQL_VERSION version announced by the JHotelReservation manifest (default 6.0.7 / 6.0.8)
SQL_BLIND  "1": vulnerable search whose result is never displayed (jhotel version fallback)
SQL_LEGACY "1": jhotel only answers the older controller=search&task=searchHotels form
"""
import html
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

APP = os.environ.get("APP", "eitube")
VULN = os.environ.get("SQL_MODE", "patched") == "vuln"
PREFIX = os.environ.get("SQL_PREFIX", "")
VERSION = os.environ.get("SQL_VERSION", "6.0.7" if VULN else "6.0.8")
BLIND = os.environ.get("SQL_BLIND", "") == "1"
CONCAT = re.compile(r"CONCAT\(0x6e6f63,(\d+)\*(\d+),0x746973[,)]")
SHAPES = {
    "eitube": re.compile(r'^-999" union select (CONCAT\([^)]*\),){5}CONCAT\([^)]*\) #$'),
    "listinghub": re.compile(r"^2' AND \(SELECT 1 FROM\(SELECT COUNT\(\*\),CONCAT\(.*FLOOR\(RAND\(0\)\*2\)\)x "
                             r"FROM INFORMATION_SCHEMA\.PLUGINS GROUP BY x\)a\)-- -$"),
    "jhotel": re.compile(r"^1 /\*!11111UNION\*/ /\*!11111SELECT\*/ 1,CONCAT\([^)]*\)(,\d+){42}-- -$"),
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _query(self, value):
        found = CONCAT.search(value)
        if VULN and not BLIND and found and SHAPES[APP].match(value):
            row = "noc%dtis" % (int(found.group(1)) * int(found.group(2)))
            if APP == "listinghub":
                row = "Duplicate entry '%s1' for key 'group_key'" % row
            self._send(200, "<html><body><div>%s</div></body></html>" % row)
        else:
            self._send(200, '<html><body><input value="%s"><p>No results</p></body></html>' % html.escape(value))

    def do_GET(self):
        url = urlsplit(self.path)
        args = parse_qs(url.query)
        if APP == "eitube" and url.path == PREFIX + "/search":
            self._query(args.get("q", [""])[0])
        elif APP == "listinghub" and url.path == PREFIX + "/pages.php":
            self._query(args.get("id", [""])[0])
        elif APP == "jhotel" and url.path == PREFIX + "/administrator/components/com_jhotelreservation/jhotelreservation.xml":
            self._send(200, '<?xml version="1.0"?>\n<extension type="component">\n<name>COM_JHOTELRESERVATION</name>\n'
                            "<version>%s</version>\n</extension>\n" % VERSION, "application/xml")
        else:
            self._send(404, "Not found")

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("latin-1")
        url = urlsplit(self.path)
        form = parse_qs(raw)
        if (APP == "jhotel" and url.path == PREFIX + "/index.php" and "option=com_jhotelreservation" in url.query
                and (form.get("controller") == ["search"] and form.get("task") == ["searchHotels"]
                     if os.environ.get("SQL_LEGACY") == "1" else form.get("task") == ["hotels.searchHotels"])):
            self._query(form.get("rooms", [""])[0])
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
