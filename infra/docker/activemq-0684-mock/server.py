#!/usr/bin/env python3
"""Mock of the Apache ActiveMQ <= 5.3 web console (CVE-2010-0684).

createDestination.action stores the JMSDestination value as a queue name;
queues.jsp lists the names. Vuln mode prints them raw, patched mode HTML-escapes them.
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs
from mocklib import serve

VULN_MODE = os.environ.get("ACTIVEMQ_MODE", "patched") == "vuln"
QUEUES = []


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
        u = urlsplit(self.path)
        if u.path == "/admin/createDestination.action":
            q = parse_qs(u.query)
            name = (q.get("JMSDestination") or [""])[0]
            if name and q.get("JMSDestinationType", [""])[0] == "queue":
                QUEUES.append(name)
            self._send(302, "")
        elif u.path == "/admin/queues.jsp":
            rows = "".join(
                "<tr><td>%s</td></tr>" % (n if VULN_MODE else html.escape(n)) for n in QUEUES
            )
            self._send(200, "<html><title>Queues</title><table>%s</table></html>" % rows)
        elif u.path == "/":
            self._send(200, "<html><title>Apache ActiveMQ</title></html>")
        else:
            self._send(404, "Not found", "text/plain")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
