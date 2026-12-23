#!/usr/bin/env python3
"""JoomSport mock (CVE-2026-6929).

JOOMSPORT_MODE:
  vuln      5.7.6: the sortf condition is run (players listed only when it holds)
  patched   5.7.8: sortf is ignored, players always listed
  noseason  5.7.6 with no public season (version only)
  subdir    vuln, WordPress in /wordpress
  catchall  every path answers the same page with a player
  other     another plugin's readme, no season
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("JOOMSPORT_MODE", "patched")
PREFIX = "/wordpress" if MODE == "subdir" else ""
VERSION = "5.7.8" if MODE == "patched" else "5.7.6"
SEASON = PREFIX + "/joomsport_season/season-2026/"
CONDITION = re.compile(r"^id`,\(SELECT/\*\*/IF\((\d+)\*(\d+)=(\d+),1,\(SELECT/\*\*/1/\*\*/UNION/\*\*/SELECT/\*\*/2\)\)\),`id$")
PLAYER = '<div class="js_div_particName"><a href="#">Alice</a></div>'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        if MODE == "catchall":
            return self._send(200, '<a href="http://mock%s">s</a><div id="joomsport-container">%s</div>' % (SEASON, PLAYER))
        if url.path == PREFIX + "/wp-content/plugins/joomsport-sports-league-results-management/readme.txt":
            title = "Some Other Plugin" if MODE == "other" else "JoomSport - for Sports: Team & League"
            return self._send(200, "=== %s ===\nStable tag: %s\n" % (title, VERSION), "text/plain")
        if MODE in ("noseason", "other"):
            return self._send(404, "Not found")
        if url.path == PREFIX + "/" and query.get("post_type") == ["joomsport_season"]:
            return self._send(200, '<h2><a href="http://mock%s">Season 2026</a></h2>' % SEASON)
        if url.path == SEASON and query.get("action") == ["playerlist"]:
            rows = PLAYER
            found = CONDITION.match(query.get("sortf", [""])[0])
            if found and MODE != "patched":
                left, right, result = (int(v) for v in found.groups())
                if left * right != result:
                    rows = ""
            return self._send(200, '<div id="joomsport-container"><table>%s</table></div>' % rows)
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
