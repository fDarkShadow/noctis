#!/usr/bin/env python3
# Mock for CVE-2009-1275 — published Apache Tiles API documentation (javadoc).
#
# Real tiles-api javadoc facts (checked on the Maven Central javadoc jars):
#   * index.html is the javadoc frameset (packageFrame / classFrame).
#   * org/apache/tiles/Definition.html of 2.0.x has no Initializable (the
#     interface appeared in 2.1.0); 2.1.0 and 2.1.1 have it and no
#     templateAttribute; 2.1.2 and later add the Definition(String, Attribute,
#     Map) constructor with the templateAttribute parameter ("Since: 2.1.2").
#
# TILES_MODE
#   vuln     : documentation of Tiles 2.1.1 (affected).
#   patched  : documentation of Tiles 2.1.2 (fixed).
#   old      : documentation of Tiles 2.0.7 (older branch, not affected).
#   catchall : answers every path with the 2.1.1 Definition page (soft-404 server).
# TILES_DIR
#   folder holding "apidocs", default "" (web root); every other path answers 404.
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("TILES_MODE", "patched")
DIR = os.environ.get("TILES_DIR", "").rstrip("/")
BASE = DIR + "/apidocs"

INDEX = (
    '<!DOCTYPE HTML PUBLIC "-//W3C//DTD HTML 4.01 Frameset//EN">\n<HTML><HEAD>'
    "<TITLE>Generated Documentation (Untitled)</TITLE></HEAD>\n"
    '<FRAMESET cols="20%,80%"><FRAME src="allclasses-frame.html" name="packageFrame">'
    '<FRAME src="overview-summary.html" name="classFrame"></FRAMESET></HTML>\n'
)


def definition_page(kind):
    body = (
        "<HTML><HEAD><TITLE>\nDefinition\n</TITLE></HEAD><BODY>\n"
        "<H2>Class Definition</H2>\n<PRE>java.lang.Object\n  <IMG SRC=\"../../../resources/inherit.gif\">"
        "org.apache.tiles.Definition</PRE>\n<DL><DT>All Implemented Interfaces:</DT>"
    )
    if kind != "2.0.7":
        body += '<DD><A HREF="../../../org/apache/tiles/Initializable.html">Initializable</A></DD>'
    body += "</DL>\n<CODE>public class <B>Definition</B></CODE>\n"
    if kind == "2.1.2":
        body += (
            "<TD>Definition(java.lang.String&nbsp;name, Attribute&nbsp;templateAttribute, "
            "java.util.Map&lt;java.lang.String,Attribute&gt;&nbsp;attributes)<DT><B>Since:</B></DT>"
            "<DD>2.1.2</DD>\n"
        )
    else:
        body += "<TD>Definition(java.lang.String&nbsp;name, java.lang.String&nbsp;template, java.util.Map attributes)\n"
    return body + "</BODY></HTML>\n"


KIND = {"vuln": "2.1.1", "catchall": "2.1.1", "patched": "2.1.2", "old": "2.0.7"}.get(MODE, "2.1.2")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if MODE == "catchall":
            self._send(200, INDEX + definition_page(KIND))
        elif path in (BASE + "/index.html", BASE + "/"):
            self._send(200, INDEX)
        elif path == BASE + "/org/apache/tiles/Definition.html":
            self._send(200, definition_page(KIND))
        else:
            self._send(404, "Not found")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
