#!/usr/bin/env python3
"""WordPress with Seriously Simple Podcasting: ssp/v1/audio_player route and plugin readme (CVE-2025-66059).

SSP_MODE    vuln (3.13.0: 200 for any episode number), patched (3.14.0: 404 for a missing episode),
            closed (REST API refused, readme of a vulnerable release), echo (another API that repeats the
            query string), other (no plugin)
SSP_PREFIX  directory WordPress lives under (default "")
"""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("SSP_MODE", "patched")
PREFIX = os.environ.get("SSP_PREFIX", "")
VERSION = "3.14.0" if MODE == "patched" else "3.13.0"
# The real 3.13.0 package still carries "Stable tag: 3.12.0".
TAG = "3.14.0" if MODE == "patched" else "3.12.0"
README = (f"=== Seriously Simple Podcasting ===\nStable tag: {TAG}\n\n== Description ==\n\nPodcasting.\n\n"
          f"== Changelog ==\n\n= {VERSION} =\n* Release.\n")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json; charset=UTF-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query, keep_blank_values=True)
        if MODE == "echo":
            return self._send(200, json.dumps({"query": url.query}))
        if MODE == "other":
            return self._send(404, "Not found", "text/plain")
        if url.path == PREFIX + "/" and query.get("rest_route") == ["/ssp/v1/audio_player"]:
            if MODE == "closed":
                return self._send(401, json.dumps({"code": "rest_not_logged_in"}))
            episode = query.get("ssp_podcast_id", [""])[0]
            if MODE == "patched":
                return self._send(404, json.dumps({"code": "rest_episode_not_found", "message": "Episode not found.",
                                                   "data": {"status": 404}}, separators=(",", ":")))
            return self._send(200, json.dumps({"id": episode, "file": "", "audio_player": None}, separators=(",", ":")))
        if url.path == PREFIX + "/wp-content/plugins/seriously-simple-podcasting/readme.txt":
            return self._send(200, README, "text/plain")
        self._send(404, "Not found", "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
