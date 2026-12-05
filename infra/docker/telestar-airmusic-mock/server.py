#!/usr/bin/env python3
"""Magic AirMusic internet radio web control mock — CVE-2019-13474.

TELESTAR / Dabman / Imperial radios on the Magic AirMusic firmware answer the
remote-control commands of their web interface without authentication. Replies
are small XML documents (forms quoted in the published advisories / checks):
  /playinfo    <result>FAIL</result> when nothing plays
  /hotkeylist  <menu><item_total>5</item_total>...</menu>
  unknown      <result><rt>INVALID_CMD</rt></result>

AIRMUSIC_MODE
  vuln            /playinfo and /hotkeylist answer without authentication.
  vuln_noplayinfo vuln, but /playinfo does not exist on this model (404) — the
                  feed must fall back to /hotkeylist.
  patched         every command requires authentication (401).
  catchall        a stub that returns <result>OK</result> for ANY path — not
                  this vulnerability; the feed's unknown-command control must
                  suppress the finding.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("AIRMUSIC_MODE", "patched")
XML = '<?xml version="1.0" encoding="UTF-8"?>'
HOTKEYS = (
    XML + "<menu><item_total>5</item_total><item_return>5</item_return>"
    + "".join(
        "<item><id>75_%d</id><status>emptyfile</status><name>Pusta</name></item>" % i
        for i in range(5)
    )
    + "</menu>"
)
INDEX = "<html><head><title>AirMusic</title></head><body>AirMusic</body></html>"


class Handler(BaseHTTPRequestHandler):
    server_version = "AirMusic"
    sys_version = ""

    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/xml"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if path in ("/", "/index.html"):
            self._send(200, INDEX, "text/html")
        elif MODE == "catchall":
            self._send(200, XML + "<result>OK</result>")
        elif MODE == "patched":
            self._send(401, XML + "<result>AUTH_REQUIRED</result>")
        elif path == "/playinfo" and MODE == "vuln":
            self._send(200, XML + "<result>FAIL</result>")
        elif path == "/hotkeylist":
            self._send(200, HOTKEYS)
        elif path == "/playinfo":
            self._send(404, "Not found", "text/plain")
        else:
            self._send(200, XML + "<result><rt>INVALID_CMD</rt></result>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
