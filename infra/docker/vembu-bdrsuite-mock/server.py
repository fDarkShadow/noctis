#!/usr/bin/env python3
"""Vembu BDRSuite mock: the two progress pages, script lines as rendered by the 7.5.0.1 image."""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

MODE = os.environ.get("VEMBU_MODE", "patched")
HEAD = """<html>
<head>
<title>%s of </title>
<script type='text/javascript'>var SG_PRD="BDRSuite";var SG_ROOT_PATH='../../../';</script>
<script language="Javascript" type="text/javascript">
"""


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=UTF-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query)

        def arg(name):
            value = query.get(name, [""])[0]
            return value if MODE == "vuln" or MODE == "other" else html.escape(value)

        if url.path == "/templates/progress/serverside/serverbackupprogress.sgp":
            title, line = "Backup Progress", 'loadXMLDoc("../../../http/reloadserverbackup.sgp?from=1&cn="+ \'%s\'  + "&bn="+\'\');' % arg("ClientName")
        elif url.path == "/templates/progress/clientside/restoreprogress.sgp":
            title, line = "Restore Progress", 'loadXMLDoc("../../../http/reloadrestore.sgp?mn=%s&rnm=&rusr=&rpwd=");' % arg("mn")
        else:
            return self._send(404, "Not found")
        if MODE == "other":
            # A catch-all echoing the query: the values come back, but not in a BDRSuite page.
            return self._send(200, "<html><body>" + line + "</body></html>")
        self._send(200, HEAD % title + line + "\n</script></head><body></body></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
