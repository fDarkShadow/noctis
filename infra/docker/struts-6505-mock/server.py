#!/usr/bin/env python3
# Mock for CVE-2008-6505 (Apache Struts 2 static content double-decoding
# directory traversal, S2-004). The framework serves /struts/* from its jar and
# decodes the path twice, so "..%252f" (an encoded "..%2f") climbs out of the
# static content directory into the webapp.
#
# Vuln mode:    reads WEB-INF content of the app mounted at STRUTS_6505_APP
#               (default /struts2-showcase, "" = ROOT) through /struts/..%252f..%252f..%252fWEB-INF...
#               (web.xml, a directory listing of WEB-INF).
# Patched mode: the traversal is rejected (404).
# STRUTS_6505_MODE=listing: like vuln but web.xml is hidden (only the WEB-INF listing is
#               served), exercising the feed's listing fallback.
# STRUTS_6505_MODE=blanket: a catch-all responder that answers every path 200
#               with a body carrying the proof markers (feed must stay silent).
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve  # provided by noctis/py-mock-base

MODE = os.environ.get("STRUTS_6505_MODE", "patched")
APP = os.environ.get("STRUTS_6505_APP", "/struts2-showcase")  # context path; "" = ROOT

WEB_XML = """<?xml version="1.0" encoding="UTF-8"?>
<web-app xmlns="http://java.sun.com/xml/ns/javaee" version="2.5">
  <display-name>Struts 2 Showcase</display-name>
  <filter>
    <filter-name>struts2</filter-name>
    <filter-class>org.apache.struts2.dispatcher.FilterDispatcher</filter-class>
  </filter>
  <filter-mapping><filter-name>struts2</filter-name><url-pattern>/*</url-pattern></filter-mapping>
</web-app>
"""
LISTING = """<html><head><title>Index of /WEB-INF</title></head><body><h1>Index of /WEB-INF</h1>
<ul><li><a href="classes/">classes/</a></li><li><a href="lib/">lib/</a></li>
<li><a href="src/">src/</a></li><li><a href="web.xml">web.xml</a></li></ul></body></html>
"""
BLANKET = WEB_XML + LISTING
TRAV = "/struts/..%252f..%252f..%252fWEB-INF"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if MODE == "blanket":
            self._send(200, BLANKET)
        elif MODE in ("vuln", "listing") and path.startswith(APP + TRAV):
            rest = path[len(APP + TRAV):]
            if rest == "/web.xml" and MODE == "vuln":
                self._send(200, WEB_XML, "application/xml")
            elif rest in ("", "/"):
                self._send(200, LISTING, "text/html")
            else:
                self._send(404, "Not found")
        else:
            self._send(404, "Not found")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)   # HTTP:80 + HTTPS:443 (cert from the base image)
