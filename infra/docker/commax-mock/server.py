#!/usr/bin/env python3
"""COMMAX mock (CVE-2021-47706 db_dump.php, CVE-2021-47710 overview.asp).

MOCK_MODE: vuln | patched | other (pages that look alike but disclose nothing)."""
import os
import re
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve  # provided by noctis/py-mock-base

MODE = os.environ.get("MOCK_MODE") or os.environ.get("COMMAX_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", head=False):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if not head:
            self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        if path == "/db_dump.php":
            forged = "CMX_ADMIN_LV=9" in (self.headers.get("Cookie") or "")
            if MODE == "vuln" and forged:
                self._send(200, "<title>::: COMMAX :::</title><a href='backup/commax_20210801.sql'>commax_20210801.sql</a>")
            elif MODE == "other":
                # the same page for everyone: nothing shows that the cookie matters
                self._send(200, "<title>::: COMMAX :::</title><script src='/js/db.sql.js'></script><a href='backup_20210801.sql'>x</a>")
            else:
                self._send(200, "<title>::: COMMAX :::</title><script>location.href='index.php'</script>")
        elif path == "/overview.asp":
            url = "rtsp://admin:s3cr3t@10.0.0.17:554/Streaming/Channels/2" if MODE == "vuln" else "rtsp://10.0.0.17:554/Streaming/ch@2 rtsp://admin:****@10.0.0.18/1"
            if MODE == "patched":
                self._send(302, "")
            else:
                self._send(200, "<HTML><HEAD><TITLE> Infomation</TITLE></HEAD><BODY><li> DVR Lists <BR>[1] %s <BR></BODY></HTML>" % url)
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
