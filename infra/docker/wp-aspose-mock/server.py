#!/usr/bin/env python3
"""WordPress with the three Aspose export plugins (CVE-2015-20123/20124/20125).

vuln: the download script returns any file. patched: the script is gone (as in the fixed releases).
windows: only win.ini exists. catchall: every file name returns passwd. other: no plugin, passwd everywhere."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("ASPOSE_MODE", "patched")
PLUGINS = {
    "aspose-doc-exporter": ("Aspose DOC Exporter", "aspose_doc_exporter_download.php"),
    "aspose-importer-exporter": ("Aspose Importer & Exporter", "aspose_import_export_download.php"),
    "aspose-pdf-exporter": ("Aspose PDF Exporter", "aspose_pdf_exporter_download.php"),
}
PASSWD = "root:x:0:0:root:/root:/bin/bash\nwww-data:x:33:33::/var/www:/usr/sbin/nologin\n"
WININI = "; for 16-bit app support\r\n[fonts]\r\n[extensions]\r\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        parts = url.path.split("/")
        if len(parts) != 5 or parts[1:3] != ["wp-content", "plugins"] or parts[3] not in PLUGINS:
            self._send(404, "Not found")
            return
        name, script = PLUGINS[parts[3]]
        if parts[4] == "readme.txt":
            if MODE == "other":
                self._send(200, "=== Another Plugin ===\n")
            else:
                self._send(200, "=== %s ===\nStable tag: %s\n" % (name, "1.0" if MODE != "patched" else "3.0"))
            return
        if parts[4] != script or MODE == "patched":
            self._send(404, "Not found")
            return
        wanted = parse_qs(url.query).get("file", [""])[0]
        if MODE in ("catchall", "other"):
            self._send(200, PASSWD, "octet/stream")
        elif MODE == "windows":
            self._send(200, WININI if wanted == "C:/Windows/win.ini" else "", "octet/stream")
        else:
            self._send(200, PASSWD if wanted == "/etc/passwd" else "", "octet/stream")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
