#!/usr/bin/env python3
"""WordPress + Object Sync for Salesforce mock (CVE-2026-15162).

OBJSYNC_MODE: vuln (2.2.13, the object type reaches SQL), patched (2.2.14, invalid type
refused), noinject (2.2.13, the request is filtered), slow (2.2.13 readme, the request is filtered and every REST call
takes 6 s), other (another plugin). OBJSYNC_DIR installs WordPress under a sub-directory.
"""
import os, re, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

MODE = os.environ.get("OBJSYNC_MODE", "patched")
ROOT = os.environ.get("OBJSYNC_DIR", "")
VERSION = "2.2.14" if MODE == "patched" else "2.2.13"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="application/json; charset=UTF-8"):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        if path == ROOT + "/wp-content/plugins/object-sync-for-salesforce/readme.txt" and MODE != "other":
            self._send(200, "=== Object Sync for Salesforce ===\nContributors: minnpost\n"
                            f"Stable tag: {VERSION}\n", "text/plain; charset=utf-8")
        else:
            self._send(404, "<html><title>Page not found</title></html>", "text/html")

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        form = {k: v[0] for k, v in parse_qs(self.rfile.read(length).decode()).items()}
        url = urlsplit(self.path)
        route = parse_qs(url.query).get("rest_route", [""])[0]
        if url.path != ROOT + "/" or route != "/object-sync-for-salesforce/push/" or MODE == "other":
            return self._send(404, '{"code":"rest_no_route"}')
        object_type = form.get("wordpress_object_type", "")
        if MODE == "slow":
            time.sleep(6)
        if MODE in ("patched", "slow") and not re.fullmatch(r"[a-z0-9_]+", object_type):
            return self._send(400, '{"code":"rest_invalid_object_type"}')
        sleep = re.search(r'" UNION SELECT SLEEP\((\d+)\)-- ', object_type)
        if MODE == "vuln" and sleep and form.get("wordpress_id") == "1":
            time.sleep(min(int(sleep.group(1)), 10))
        self._send(200, '{"code":null,"result":[]}')


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
