#!/usr/bin/env python3
"""WordPress HTML5 MP3 Player with Playlist mock — CVE-2014-9177 (playlist.php path disclosure).

WPMP3_MODE:
  vuln     html5plus/playlist.php prints the PHP fatal error (get_row() on null) naming the path (200).
  patched  the plugin file is not reachable (404).
  other    a different PHP fatal error naming another function and file (must stay clean).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("WPMP3_MODE", "patched")
DIRS = ("", "/wordpress", "/wp", "/blog")
FILE = "/wp-content/plugins/html5-mp3-player-with-playlist/html5plus/playlist.php"
FATAL = ("<br />\n<b>Fatal error</b>:  Call to a member function get_row() on a non-object in "
         "<b>/var/www/html%s" + FILE + "</b> on line <b>18</b><br />\n")
OTHER = ("<br />\n<b>Fatal error</b>:  Call to undefined function  other_helper() in "
         "<b>/srv/app/lib/helper.php</b> on line <b>3</b><br />\n")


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
        path = urlsplit(self.path).path
        for d in DIRS:
            if path == d + FILE:
                if MODE == "vuln":
                    return self._send(200, FATAL % d)
                if MODE == "other":
                    return self._send(200, OTHER)
                return self._send(404, "Not found")
        return self._send(404, "Not found")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
