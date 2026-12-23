#!/usr/bin/env python3
"""WordPress with PickPlugins Question Answer: readme, pages REST search and the profile card (CVE-2026-10207).

QA_MODE:
  vuln      - 1.2.73: the id parameter reaches the follow query
  subdir    - same as vuln, WordPress under /blog
  noprofile - 1.2.73 with no page showing profiles: only the readme can be read
  patched   - a later release that binds the id parameter
  catchall  - every profile page shows "following", whatever the id
  other     - another plugin under the same folder name
"""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("QA_MODE", "patched")
PREFIX = "/blog" if MODE == "subdir" else ""
TRUE_PAYLOAD = "0' UNION SELECT 1,1,1,1 FROM DUAL WHERE 1337*7331=9801547-- -"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        if url.path == PREFIX + "/wp-content/plugins/question-answer/readme.txt":
            if MODE == "other":
                return self._send(200, "=== Another Plugin ===\nStable tag: 1.0.0\n", "text/plain")
            version = "1.3.0" if MODE == "patched" else "1.2.73"
            return self._send(200, "\ufeff=== PickPlugins Question Answer ===\n\tStable tag: %s\n" % version, "text/plain")
        if query.get("rest_route") == ["/wp/v2/pages"] and url.path == PREFIX + "/":
            links = []
            if MODE not in ("noprofile", "other"):
                link = "http://%s%s/?page_id=6" % (self.headers.get("Host", "localhost"), PREFIX)
                links.append({"link": link})
            return self._send(200, json.dumps(links).replace("/", "\\/"), "application/json")
        if url.path == PREFIX + "/" and query.get("page_id") == ["6"] and MODE not in ("noprofile", "other"):
            author = query.get("id", [""])[0]
            following = MODE == "catchall" or (MODE in ("vuln", "subdir") and author == TRUE_PAYLOAD)
            escaped = author.replace("&", "&amp;").replace('"', "&quot;").replace("'", "&#039;").replace("<", "&lt;")
            return self._send(200, '<div id="qa-user-profile" class="qa-user-profile"><div class="author-follow qa-follow %s" '
                                   'author_id="%s">%s</div></div>'
                              % ("following" if following else "", escaped, "Following" if following else "Follow"))
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
