#!/usr/bin/env python3
"""WP Forum Server 1.6.5 mock — CVE-2011-1047 (feed.php topic SQL injection).

vuln:    topic is concatenated into the query; a UNION SELECT concat(...) is evaluated and
         its value shows up in the RSS channel title ("Topic:  <value>").
patched: topic is cast to an integer; the feed title carries the topic name only.
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN_MODE = os.environ.get("WPFORUM_MODE", "patched") == "vuln"
EXPR = re.compile(r"union\s+select\s+concat\(0x([0-9a-f]+),(\d+)\*(\d+),0x([0-9a-f]+)\)", re.I)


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
        url = urlsplit(self.path)
        if not url.path.endswith("/wp-content/plugins/forum-server/feed.php"):
            self._send(404, "Not found")
            return
        topic = parse_qs(url.query).get("topic", [""])[0]
        title = "Topic: "
        m = EXPR.search(topic) if VULN_MODE else None
        if m:
            pre = bytes.fromhex(m.group(1)).decode()
            post = bytes.fromhex(m.group(4)).decode()
            title += " %s%d%s" % (pre, int(m.group(2)) * int(m.group(3)), post)
        else:
            title += " General discussion"
        self._send(200, "<?xml version=\"1.0\"?><rss version=\"2.0\"><channel><title>My Blog %s</title>"
                   "<link>/</link></channel></rss>" % title, "application/rss+xml")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
