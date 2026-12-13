#!/usr/bin/env python3
"""WPtouch path disclosure mock. WPTOUCH_MODE: vuln (wptouch.php fatal error under /wordpress), patched (404),
echo (every file of the plugin directory returns the fatal error -> control suppresses)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("WPTOUCH_MODE", "patched")
DIR = "/wordpress/wp-content/plugins/wptouch/"
ERR = (b"<br />\n<b>Fatal error</b>:  Call to undefined function load_plugin_textdomain() in "
       b"<b>/var/www/wordpress/wp-content/plugins/wptouch/wptouch.php</b> on line 36<br />\n")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body=b""):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?")[0]
        if MODE == "vuln" and path == DIR + "wptouch.php":
            self._send(500, ERR)
        elif MODE == "echo" and path.startswith(DIR):
            self._send(500, ERR)
        else:
            self._send(404, "Not found")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
