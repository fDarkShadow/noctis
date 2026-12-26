#!/usr/bin/env python3
"""WordPress plugin mock for the CVE-2024-1061 and CVE-2024-5522 feeds.

WP_VARIANT  a plugin version (on a site that has its tables): its REST view and video routes behave like that release and readme.txt announces it
            readme-<version>  only readme.txt answers (REST API closed, or a new install without the video table)
            catchall          every request gets the same 200 reply echoing the request target
            other             another plugin's readme.txt, no route
WP_PREFIX   directory WordPress lives under (default "")
"""
import json
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

VARIANT = os.environ.get("WP_VARIANT", "other")
PREFIX = os.environ.get("WP_PREFIX", "")
LIVE = not VARIANT.startswith("readme-") and VARIANT not in ("other", "catchall")
VERSION = VARIANT.removeprefix("readme-")


def ver(v):
    return tuple(int(x) for x in v.split(".") if x.isdigit())


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        if VARIANT == "catchall":
            return self._send(200, unquote(self.path))
        if not url.path.startswith(PREFIX + "/"):
            return self._send(404, "Not found")
        path = url.path[len(PREFIX):]
        if path == "/wp-content/plugins/html5-video-player/readme.txt":
            title = "Another Plugin" if VARIANT == "other" else "Html5 Video Player - mp4 player"
            version = "1.0" if VARIANT == "other" else VERSION
            return self._send(200, "=== %s ===\nContributors: noctis\nStable tag: %s\n\n== Description ==\n" % (title, version), "text/plain")
        query = {k: v[-1] for k, v in parse_qs(url.query).items()}
        if LIVE and path == "/" and query.get("rest_route") == "/h5vp/v1/video/1":
            return self._video(query.get("id", ""))
        if not LIVE or path != "/" or query.get("rest_route") != "/h5vp/v1/view/1":
            return self._send(404, "Not found")
        # releases from 2.5.25 bind the id as a string, so an injected statement matches no row
        m = re.fullmatch(r"0' UNION SELECT 1,(\d+)\*(\d+),3,4,5,6,7-- -", query.get("id", ""))
        if ver(VERSION) >= (2, 5, 25) or not m:
            return self._send(404, '{"code":"not_found","message":"Data not found","data":{"status":404}}', "application/json")
        row = dict(zip(("id", "user_id", "duration", "video_id", "ip_address", "created_at", "updated_at"),
                       ("1", str(int(m[1]) * int(m[2])), "3", "4", "5", "6", "7")))
        self._send(200, json.dumps(row, separators=(",", ":")), "application/json")

    def _video(self, ident):
        # releases from 2.5.27 prepare the statement, so an injected one matches no row
        m = re.fullmatch(r"0' UNION SELECT 1,(\d+)\*(\d+),3,4,5,6,7,8-- -", ident)
        if ver(VERSION) >= (2, 5, 27) or not m:
            return self._send(404, '{"code":"not_found","message":"Data not found","data":{"status":404}}', "application/json")
        row = dict(zip(("id", "title", "src", "type", "user_id", "external_id", "created_at", "updated_at"),
                       ("1", str(int(m[1]) * int(m[2])), "3", "4", "5", "6", "7", "8")))
        self._send(200, json.dumps(row, separators=(",", ":")), "application/json")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
