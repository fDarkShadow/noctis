#!/usr/bin/env python3
"""Joomla Sexy Polling Reloaded mock for CVE-2026-78072: component manifest and poll page.
SEXY_MODE: vuln (5.6.0, header injectable), patched (5.6.1), nopoll (5.6.0, no poll page),
filtered (5.6.0 announced, header escaped), echo (marks every poll voted), other (another component)."""
import os
import re
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("SEXY_MODE", "patched")
QUERY = re.compile(r"^zz' UNION SELECT \* FROM \(\(SELECT 'a'\)a JOIN \(SELECT '2099-01-01'\)b\) WHERE (\d+)=(\d+)-- x$")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        if url.path == "/administrator/components/com_sexypolling/com_sexypolling.xml":
            name = "COM_OTHER" if MODE == "other" else "COM_SEXYPOLLING"
            version = "5.6.1" if MODE in ("patched", "echo") else "5.6.0"
            xml = ('<?xml version="1.0"?><extension type="component"><name>%s</name><version>%s</version>'
                   '</extension>' % (name, version))
            return self._send(200, xml, "application/xml")
        query = parse_qs(url.query)
        if (url.path == "/index.php" and query.get("option") == ["com_sexypolling"]
                and query.get("poll") == ["1"] and MODE not in ("nopoll", "other")):
            forwarded = self.headers.get("X-Forwarded-For", "")
            m = QUERY.match(forwarded.split(",")[0])
            voted = bool(MODE == "vuln" and m and m.group(1) == m.group(2)) or MODE == "echo"
            push = 'votedIds.push(Array("1","0","never"));' if voted else ""
            page = ('<html><div class="polling_container" id="poll_1"></div><script>var sexyIp = "10.0.0.1";'
                    'if (typeof votedIds === \'undefined\') { var votedIds = new Array();};%s</script></html>' % push)
            return self._send(200, page)
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
