#!/usr/bin/env python3
"""Mock of filter/jmol/js/jsmol/php/jsmol.php (CVE-2025-34031 file read, CVE-2025-34032 XSS), following the replies of the real script."""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

MODE = os.environ.get("MOODLE_JMOL_MODE", "patched")
PATH = "/filter/jmol/js/jsmol/php/jsmol.php"
FILES = {
    "file:///etc/passwd": "root:x:0:0:root:/root:/bin/bash\nwww-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\n",
    "file:///c:/windows/win.ini": "; for 16-bit app support\r\n[fonts]\r\n[extensions]\r\n",
    "php://filter/resource=jsmol.php": "<?php\n  $myerror = \"jsmol.php unrecognized call: $call\";\n",
}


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
        q = {k: v[0] for k, v in parse_qs(url.query).items()}
        data = q.get("data", "")
        if MODE == "echo":
            # A server that reflects the data parameter at every path but is not jsmol.php.
            self._send(200, data)
            return
        if MODE == "catchall":
            # Every URL returns a passwd-like page, whatever is asked for.
            self._send(200, FILES["file:///etc/passwd"], "text/plain")
            return
        base = "/moodle" if MODE == "subdir_vuln" else ""
        if url.path != base + PATH or MODE == "patched":
            self._send(404, "Not found", "text/plain")
        elif q.get("call") == "getRawDataFromDatabase":
            # The real script returns an empty body for a file it cannot open.
            query = q.get("query", "")
            wanted = {"windows_vuln": "win.ini", "basedir_vuln": "resource=jsmol.php"}.get(MODE, "passwd")
            body = "" if MODE == "no_read" or wanted not in query else FILES.get(query, "")
            if MODE == "any_query":
                # Answers passwd whatever is asked for, next to the real error message.
                body = FILES["file:///etc/passwd"]
            self._send(200, body, "text/plain; charset=x-user-defined")
        elif q.get("call") != "saveFile" and MODE == "no_marker":
            self._send(200, "unknown request")
        elif q.get("call") != "saveFile":
            self._send(200, "jsmol.php unrecognized call: " + html.escape(q.get("call", "")))
        elif MODE == "escaped":
            self._send(200, html.escape(data))
        else:
            self._send(200, data, q.get("mimetype", "application/octet-stream") + ";charset=UTF-8")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
