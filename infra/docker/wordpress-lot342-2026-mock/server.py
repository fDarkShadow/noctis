#!/usr/bin/env python3
"""Mock of five WordPress plugins (CVE-2026-27053, -34886, -34901, -39480, -39503).

L342_PRODUCT: plugin slug. L342_MODE: vuln (last affected release) or patched (first fixed release).
L342_PREFIX: WordPress sub-directory. L342_VARIANT=other: the readme path serves another plugin's readme with an
old version. L342_LINKED=1 (iControlWP): the site is already connected, no pairing key is returned."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

# slug: (readme title, last affected release, fixed release)
PLUGINS = {
    'videowhisper-live-streaming-integration': ('Broadcast Live Video - Live Streaming : WebRTC, HLS, RTSP, RTMP', '7.1.2', '7.1.3'),
    'simple-membership': ('Simple Membership', '4.7.1', '4.7.2'),
    'backup-backup': ('Backup Migration', '2.1.1', '2.1.2'),
    'easy-digital-downloads': ('Easy Digital Downloads - eCommerce Payments and Subscriptions made easy', '3.6.5', '3.6.6'),
    'worpit-admin-dashboard-plugin': ('iControlWP', '5.5.3', '5.5.4'),
}
SLUG = os.environ.get("L342_PRODUCT", "simple-membership")
PREFIX = os.environ.get("L342_PREFIX", "")
MODE = os.environ.get("L342_MODE", "patched")
LINKED = os.environ.get("L342_LINKED") == "1"


def release():
    _, affected, fixed = PLUGINS[SLUG]
    return affected if MODE == "vuln" else fixed


def readme():
    title, version = PLUGINS[SLUG][0], release()
    if os.environ.get("L342_VARIANT") == "other":
        title, version = "Some Other Plugin", "1.0.0"
    return ("=== %s ===\nContributors: noctis\nStable tag: %s\nLicense: GPLv2 or later\n\n"
            "== Changelog ==\n\n= %s =\n* Release.\n\n= 1.0.0 =\n* First.\n") % (title, version, version)


def handshake(host):
    # Reply format of the plugin's SendAppApiResponse
    body = ("<icwp>http://%s%s/wp-content/plugins/%s/?ver=%s</icwp><icwpencoding>none</icwpencoding>"
            "<icwpversion>%s</icwpversion>") % (host, PREFIX, SLUG, release(), release())
    if MODE == "vuln" and not LINKED:
        body += "<icwpauth>NoctisMockPairingKey0001</icwpauth>"
    return body


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain; charset=UTF-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        if url.path == PREFIX + "/wp-content/plugins/%s/readme.txt" % SLUG:
            return self._send(200, readme())
        if (SLUG == "worpit-admin-dashboard-plugin" and os.environ.get("L342_VARIANT") != "other"
                and url.path == PREFIX + "/" and url.query == "geticwppluginurl=1"):
            return self._send(200, handshake(self.headers.get("Host", "localhost")), "text/html")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
