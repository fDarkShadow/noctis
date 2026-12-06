#!/usr/bin/env python3
"""Mock for CVE-2015-6513 (Joomla J2Store). Vuln: the component manifest reports 3.1.6.
Patched: it reports 3.1.7."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VER = "3.1.6" if os.environ.get("J2STORE_MODE", "patched") == "vuln" else "3.1.7"
XML = ('<?xml version="1.0" encoding="utf-8"?>\n<extension version="3.0" type="component" method="upgrade">\n'
       '<name>com_j2store</name>\n<author>J2Store</author>\n<version>%s</version>\n'
       '<description>J2Store - Joomla ecommerce</description>\n</extension>\n' % VER)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        path = self.path.split("?")[0]
        if path in ("/administrator/components/com_j2store/com_j2store.xml",
                    "/joomla/administrator/components/com_j2store/com_j2store.xml"):
            body, code = XML.encode(), 200
        else:
            body, code = b"Not found", 404
        self.send_response(code)
        self.send_header("Content-Type", "text/xml" if code == 200 else "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    do_POST = do_GET


if __name__ == "__main__":
    serve(Handler, HTTPServer)
