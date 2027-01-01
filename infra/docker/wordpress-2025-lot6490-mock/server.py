#!/usr/bin/env python3
"""WordPress mock for lot 6490: Music Press Pro (CVE-2025-30591), Advanced Dewplayer
(CVE-2025-30592), AppExperts (CVE-2025-30609), Chatbox Manager (CVE-2025-30790), H5PxAPIkatchu
(CVE-2025-30821). LOT6490_VARIANT: nologs, otherproduct, catchall."""
import os
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("LOT6490_MODE", "patched") == "vuln"
VARIANT = os.environ.get("LOT6490_VARIANT", "")

READMES = {
    "appexperts/readme.txt": ("APPExperts - Mobile App Builder for WordPress", "1.4.3" if VULN else "1.4.5"),
    "wa-chatbox-manager/README.txt": ("Chatbox Manager", "1.2.2" if VULN else "1.2.3"),
    "h5pxapikatchu/readme.txt": ("SNORDIAN's H5PxAPIkatchu", "0.4.14" if VULN else "0.4.15"),
}


def log_text():
    stamp = time.strftime("%H:%M:%S %d-%b-%Y", time.gmtime(time.time() - 86400))
    return (f"[{stamp}] [31] : [INFO] - App Expert Version            : 1.4.3 \n"
            f"[{stamp}] [32] : [INFO] - Wordpress Version             : 6.6.2 \n")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        if VARIANT == "catchall":
            return self._send(200, f"<html><body>{self.path} This file can not be download "
                                   "<h1>Error 404: File Not Found: <br /><em></em></h1> "
                                   "App Expert Version : 1.4.3</body></html>")
        other = VARIANT == "otherproduct"
        for path, (name, version) in READMES.items():
            if url.path == "/wp-content/plugins/" + path:
                title = "Another Plugin" if other else name
                return self._send(200, f"=== {title} ===\nStable tag: {version}\n\n== Changelog ==\n\n= {version} =\n* Release\n\n= 0.1 =\n",
                                  "text/plain")
        if VULN and not other:
            if url.path == "/" and query.get("song_id") == ["0"] and "download" in self.path:
                return self._send(404, "<h1>Error 404: File Not Found: <br /><em></em></h1>")
            if url.path == "/wp-content/plugins/advanced-dewplayer/includes/download-file.php":
                return self._send(200, "This file can not be download")
            yesterday = time.strftime("%Y-%m-%d", time.gmtime(time.time() - 86400))
            if VARIANT != "nologs" and url.path == f"/wp-content/uploads/ae-logs/log-{yesterday}.log":
                return self._send(200, log_text(), "text/plain")
        if url.path == "/":
            return self._send(200, "<html><body>Blog</body></html>")
        return self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
