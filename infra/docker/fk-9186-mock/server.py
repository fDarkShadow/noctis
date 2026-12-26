#!/usr/bin/env python3
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

# FunnelKit Automations email open tracking. vuln: 3.2.0 runs the injected UNION row, patched: 3.3.0 prepares it.
VULN = os.environ.get("FK_MODE", "patched") == "vuln"
GIF = b"GIF89a\x01\x00\x01\x00\x80\x00\x00\x00\x00\x00\xff\xff\xff;"
UNION = re.compile(r"^x' UNION SELECT (NULL(?:,NULL)*) FROM DUAL WHERE (\d+)\*(\d+)=(\d+)-- -$")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        body = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        if os.environ.get("FK_GIF_ALWAYS"):
            return self._send(200, GIF, "image/gif")
        if os.environ.get("FK_OTHER"):
            return self._send(200, "<html>Another site</html>")
        if url.path == "/wp-content/plugins/wp-marketing-automations/readme.txt":
            if os.environ.get("FK_NO_README"):
                return self._send(404, "Not found")
            version = "3.2.0" if VULN else "3.3.0"
            return self._send(200, "=== Marketing Automation By FunnelKit ===\nStable tag: %s\n" % version, "text/plain")
        q = parse_qs(url.query)
        if url.path == "/" and q.get("bwfan-track-action") == ["open"]:
            m = UNION.match(q.get("bwfan-track-id", [""])[0])
            if VULN and not os.environ.get("FK_NO_SQL") and m and len(m.group(1).split(",")) == 21 \
                    and int(m.group(2)) * int(m.group(3)) == int(m.group(4)):
                return self._send(200, GIF, "image/gif")
            return self._send(200, "")
        return self._send(200, "<html>WordPress</html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
