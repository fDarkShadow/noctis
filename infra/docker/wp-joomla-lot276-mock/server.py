#!/usr/bin/env python3
"""VikAppointments, MP3 Audio Player by Sonaar and Regular Labs Library.

L276_PRODUCT: vap | sonaar | rl
L276_MODE:    vuln | patched
L276_VARIANT: "" | windows (vap: only win.ini) | fallback (vulnerable version, proof not applicable)
              | catchall (patched version, answers the proof to every request)
"""
import base64
import json
import os
import zlib
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

PRODUCT = os.environ.get("L276_PRODUCT", "vap")
VULN = os.environ.get("L276_MODE", "patched") == "vuln"
VARIANT = os.environ.get("L276_VARIANT", "")

SONAAR = "/wp-content/plugins/mp3-music-player-by-sonaar/"
CSV = "//var/www/html" + SONAAR + "templates/example_of_csv_file_to_import.csv"
TRACKS = json.dumps({"playlist_name": "Combined Tracks", "tracks": [{"track_title": "Beach Breeze"}]},
                    separators=(",", ":"))
PASSWD = "root:x:0:0:root:/root:/bin/bash\n"
WININI = "; for 16-bit app support\n[fonts]\n"


def viewer(content):
    html = '<div class="managefile-wrapper"><textarea>%s</textarea></div>' % content
    return json.dumps([html]).replace("/", "\\/")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body="", ct="text/html; charset=UTF-8", headers=()):
        data = body.encode()
        self.send_response(code)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        q = parse_qs(url.query)
        if PRODUCT == "sonaar":
            if url.path == SONAAR + "README.txt":
                return self._send(200, "=== MP3 Audio Player – Music Player, Podcast Player & Radio by Sonaar ===\n"
                                  "Stable tag: %s\n" % ("5.17.3" if VULN else "5.18"), "text/plain")
            if url.path == "/" and q.get("load") == ["playlist.json"]:
                name = q.get("import_file", [""])[0]
                if VARIANT == "catchall":
                    return self._send(200, TRACKS, "application/json")
                if not VULN:
                    return self._send(400, '{"success":false,"data":{"message":"Invalid import URL."}}')
                return self._send(200, TRACKS if name == CSV and VARIANT != "fallback" else '""', "application/json")
        if PRODUCT == "vap" and url.path == "/wp-content/plugins/vikappointments/readme.txt":
            return self._send(200, "=== VikAppointments Services Booking Calendar ===\nStable tag: %s\n"
                              % ("1.2.24" if VULN else "1.2.25"), "text/plain")
        if PRODUCT == "rl":
            if url.path == "/plugins/system/regularlabs/regularlabs.xml":
                return self._send(200, '<?xml version="1.0"?>\n<extension type="plugin">\n'
                                  "  <name>PLG_SYSTEM_REGULARLABS</name>\n  <version>%s</version>\n</extension>\n"
                                  % ("21.6.25657" if VULN else "23.9.3040"), "application/xml")
            if url.path == "/index.php" and q.get("plugin") == ["regularlabs"]:
                raw = base64.b64decode(q.get("rlatt_0", [""])[0])
                field = json.loads(zlib.decompress(raw, -15)).get("field")
                hit = VULN and VARIANT != "fallback" and field == "../../../templates/system/offline"
                if hit or VARIANT == "catchall":
                    return self._send(500, "<title>Error: 0 Call to undefined method "
                                      "PlgSystemRegularLabs::setHtml5()</title>")
                return self._send(200)
        self._send(404, "Not found")

    def do_POST(self):
        url = urlsplit(self.path)
        length = int(self.headers.get("Content-Length") or 0)
        form = parse_qs(self.rfile.read(length).decode(), keep_blank_values=True)
        if PRODUCT == "vap" and url.path == "/wp-admin/admin-ajax.php":
            name = form.get("cid[0]", [""])[0]
            if VARIANT == "catchall":
                return self._send(200, viewer(PASSWD + WININI))
            if not VULN or VARIANT == "fallback" or form.get("option") != [""]:
                return self._send(303, headers=[("Location", "index.php")])
            files = {"C:/Windows/win.ini": WININI} if VARIANT == "windows" else {"/etc/passwd": PASSWD}
            if name in files:
                return self._send(200, viewer(files[name]))
            return self._send(500, "File [%s] not found" % name)
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
