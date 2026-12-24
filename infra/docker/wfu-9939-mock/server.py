#!/usr/bin/env python3
"""WordPress File Upload downloader: vuln (4.24.12, file named by cookies), patched (4.24.14), catch-all, other."""
import os
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit
from mocklib import serve

MODE = os.environ.get("WFU_MODE", "patched")
BASE = os.environ.get("WFU_BASE", "") + "/wp-content/plugins/wp-file-upload/"
FILES = {
    "/etc/passwd": "root:x:0:0:root:/root:/bin/bash\n",
    "C:/windows/win.ini": "; for 16-bit app support\n[fonts]\n[extensions]\n",
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8", headers=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for k, v in headers:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _attach(self, name, body):
        self._send(200, body, "application/octet-stream",
                   [("Content-Disposition", 'attachment; filename="%s"' % name)])

    def do_GET(self):
        path = urlsplit(self.path).path
        if path == BASE + "readme.txt":
            title = "Contact Form" if MODE == "other" else "Wordpress File Upload"
            return self._send(200, "=== %s ===\nStable tag: \"trunk\"\n" % title, "text/plain")
        if path != BASE + "wfu_file_downloader.php":
            return self._send(404, "Not found")
        if MODE == "catchall":
            return self._attach("passwd", FILES["/etc/passwd"])
        if MODE == "patched":
            return self._send(200, "")
        c = SimpleCookie(self.headers.get("Cookie", ""))
        try:
            target = c["wfu_ABSPATH"].value + c["wfu_storage_noctisfile"].value
        except KeyError:
            return self._send(200, "")
        if MODE == "windows":
            ok = target == "C:/windows/win.ini"
        else:
            ok = target == "/etc/passwd"
        if not ok:
            if MODE == "windows":  # display_errors=On: the fatal error of the missing file is answered with 200
                return self._send(200, "<br />\n<b>Fatal error</b>: Failed opening required '/wp-load.php'")
            return self._send(500, "")
        return self._attach(target.rsplit("/", 1)[1], FILES[target])


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
