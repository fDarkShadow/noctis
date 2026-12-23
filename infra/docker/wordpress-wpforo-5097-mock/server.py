#!/usr/bin/env python3
"""wpForo mock for CVE-2026-5097: readme, forum page with the public nonce, draft history AJAX action.
WPFORO_MODE: vuln (2.4.17, injectable), patched (3.0.0), noforum (2.4.17, readme only),
escaped (2.4.17 announced, value escaped), other (another plugin)."""
import html
import json
import os
import re
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("WPFORO_MODE", "patched")
NONCE = "4e05170d80"
INJECTION = re.compile(r"^zz\*'\)union/\*\*/select\*from\(.*\(select\((\d+)\*(\d+)\)body\)")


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
        path = urlsplit(self.path).path
        version = "3.0.0" if MODE == "patched" else "2.4.17"
        if path == "/wp-content/plugins/wpforo/readme.txt":
            name = "Some Other Plugin" if MODE == "other" else "wpForo Forum"
            return self._send(200, "=== %s ===\nStable tag: %s\n" % (name, version))
        if path == "/community/" and MODE not in ("noforum", "other"):
            ajax = "http:\\/\\/%s\\/wp-admin\\/admin-ajax.php?lang=en" % self.headers.get("Host", "localhost")
            page = ('<html><div id="wpforo-wrap"></div><script>var wpforo = {"ajax_url":"%s",'
                    '"nonces":{"wpforo_get_revisions_history":"%s"}};</script></html>' % (ajax, NONCE))
            return self._send(200, page, "text/html")
        self._send(404, "Not found")

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        form = {k: v[0] for k, v in parse_qs(self.rfile.read(length).decode("utf-8", "replace")).items()}
        if urlsplit(self.path).path != "/wp-admin/admin-ajax.php" or MODE in ("noforum", "other"):
            return self._send(404, "Not found")
        referer = urlsplit(self.headers.get("Referer", "")).netloc
        if form.get("_wpfnonce") != NONCE or referer != self.headers.get("Host"):
            return self._send(403, "-1")
        value = form.get("referer", "")
        marker = value.find("/community/")
        m = INJECTION.match(value[marker + len("/community/"):]) if marker >= 0 else None
        data = {"revisions_count": 0, "revisionhtml": ""}
        if m and MODE == "vuln":
            product = int(m.group(1)) * int(m.group(2))
            data = {"revisions_count": 1, "revisionhtml":
                    '<div class="wpforo-revision"><div class="wpforo-revision-body"><p>%s</p></div></div>'
                    % html.escape(str(product))}
        # The real site answers 404 here (the referer path is no page) with the AJAX reply in the body.
        self._send(404, json.dumps({"success": bool(data["revisions_count"]), "data": data}).replace("/", "\\/"),
                   "application/json")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
