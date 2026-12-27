#!/usr/bin/env python3
"""WordPress plugin mock for CVE-2024-44013/44015/44016/44017/44018.

LOT_MODE: vuln (affected releases), patched (later releases, MH Board ignores the parameter),
other (other plugins' readmes), catchall (the OPML document answers every request).
LOT_BOARD: none (no board page), opml (the board page always carries an OPML document).
LOT_PERMALINKS=pretty: the board is /forum/ and only mh_type is read, as WordPress does.
LOT_BASE: subdirectory of the site. LOT_README=blocked: readme files answer 403. LOT_TITLE: translated OPML title.
"""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("LOT_MODE", "patched")
BOARD = os.environ.get("LOT_BOARD", "page")
PRETTY = os.environ.get("LOT_PERMALINKS") == "pretty"
VULN = MODE == "vuln"
TITLE = os.environ.get("LOT_TITLE", "Links for t")
BASE = os.environ.get("LOT_BASE", "")
README = os.environ.get("LOT_README", "served")

# slug: (readme title, contributors, affected stable tag, later stable tag)
PLUGINS = {
    "vr-calendar-sync": ("VR Calendar", "Innate Images, LLC", "2.4.0", "2.4.7"),
    "users-control": ("UsersControl - Users Profile", "IstmoPlugins", "1.0.16", "1.0.17"),
    "podiant": ("Podiant", "amarksteadman", "1.1", "1.2"),
    # The real MH Board 1.3.2.1 readme is stale: generic title, Stable tag 1.1.
    "mh-board": ("Plugin Name", "ssamture", "1.1", "1.4"),
    "instant-chat-wp": ("Instant Chat Floating Button for WordPress Websites", "IstmoPlugins", "1.0.5", "1.0.6"),
}
OPML = '<?xml version="1.0"?>\n<opml version="1.0">\n<head>\n\t\t<title>\n\t\t%s\t\t</title>\n\t\t<dateCreated>Sun, 27 Dec 2026 00:00:00 GMT</dateCreated>\n</head>\n<body></body>\n</opml>\n' % TITLE
BOARD_HTML = '<div id="mh-board" class="content clearfix"><table class="mh_board_list"></table></div>'


def readme(slug):
    title, author, old, new = PLUGINS[slug]
    tag = new if MODE == "patched" else old
    if MODE == "other":
        title, author = "Another Plugin", "someone"
    text = "=== %s ===\nContributors: %s\nStable tag: %s\n\n" % (title, author, tag)
    if slug == "mh-board" and MODE != "other":
        text += "MH Board is bulletin board for WordPress.\n"
    return text


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        if MODE == "catchall":
            return self._send(200, OPML, "text/xml")
        if not url.path.startswith(BASE + "/"):
            return self._send(404, "Not found")
        path = url.path[len(BASE):]
        parts = path.split("/")
        if README == "blocked" and path.endswith("/readme.txt"):
            return self._send(403, "Forbidden")
        if len(parts) == 5 and parts[1:3] == ["wp-content", "plugins"] and parts[4] == "readme.txt" and parts[3] in PLUGINS:
            return self._send(200, readme(parts[3]), "text/plain")
        if query.get("rest_route") == ["/wp/v2/pages"]:
            pages = []
            if BOARD != "none" and MODE != "other":
                link = "http://mock.test" + BASE + ("/forum/" if PRETTY else "/?page_id=5")
                pages.append({"link": link, "content": {"rendered": BOARD_HTML}})
            return self._send(200, json.dumps(pages, separators=(",", ":")).replace("/", "\\/"), "application/json")
        board_path = path == "/forum/" if PRETTY else path == "/" and query.get("page_id") == ["5"]
        if board_path and BOARD != "none" and MODE != "other":
            kind = query.get("mh_type" if PRETTY else "type", [""])[0]
            body = BOARD_HTML
            if BOARD == "opml" or (VULN and kind.endswith("/wp-links-opml")):
                body = BOARD_HTML + OPML
            return self._send(200, body)
        return self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
