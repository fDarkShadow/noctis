#!/usr/bin/env python3
"""LayerSlider mock for CVE-2024-2879.

LS_MODE:
  vuln       admin-ajax.php sleeps as asked by the injected SLEEP(n); assets 7.10.0
  patched    admin-ajax.php answers at once; assets 7.10.1
  blocked    a firewall answers 403 to the probe; assets 7.10.0 (version-only finding)
  libs       only libraries bundled in the plugin carry 7.10.0 (must stay clean)
  slow       every admin-ajax.php call is slow, whatever it asks (must stay clean)
  other      no LayerSlider stylesheet, admin-ajax.php sleeps (must stay clean)
"""
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import unquote_plus

from mocklib import serve

MODE = os.environ.get("LS_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ctype="text/html"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        path = self.path.split("?")[0]
        base = "/wp-content/plugins/LayerSlider/assets/static/"
        if path == base + "public/front.css" and MODE != "other":
            return self._send(200, ".ls-clearfix:before { content: ''; }", "text/css")
        if path == "/wp-admin/admin-ajax.php":
            if MODE == "blocked":
                return self._send(403, "Forbidden")
            asked = re.search(r"SLEEP\((\d+)\)", unquote_plus(self.path))
            if MODE == "slow":
                time.sleep(6)
            elif asked and MODE in ("vuln", "other"):
                time.sleep(min(int(asked.group(1)), 6))
            return self._send(200, "<script></script>")
        if path == "/":
            version = "7.10.1" if MODE == "patched" else "7.10.0"
            asset = "public/layerslider/swiper.min.js" if MODE == "libs" else "layerslider/js/layerslider.kreaturamedia.jquery.js"
            if MODE in ("slow", "other"):
                return self._send(200, "<html><body>Home</body></html>")
            return self._send(200, '<html><head><script src="%s%s?ver=%s"></script></head></html>'
                              % (base.replace("/assets/static/", "/assets/"), asset, version))
        return self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
