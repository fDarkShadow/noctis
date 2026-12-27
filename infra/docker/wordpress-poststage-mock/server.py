#!/usr/bin/env python3
"""WordPress plugins mock: Post Sync, CalendApp, R3W InstaFeed, WP Image Uploader and StageShow.

PRODUCT picks the plugin, MOCK_VARIANT vuln or patched. MOCK_MODE: absent (no plugin), and for StageShow
nopage (readme only) or plain (no REST page list, box office at /box-office/).
"""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import quote, unquote, urlsplit

from mocklib import serve

VULN = os.environ.get("MOCK_VARIANT", "patched") == "vuln"
PRODUCT = os.environ.get("PRODUCT", "")
MODE = os.environ.get("MOCK_MODE", "")


def readme(title, version, line=""):
    return f"=== {title} ===\nStable tag: {version}\n\n{line}\n"


# The patched releases of the closed plugins are fictitious: none was published.
READMES = {
    "post-sync": readme("Plugin Name", "1.1" if VULN else "1.2", "Post on multipile remote nodes when you publish a new post."),
    "calendapp": readme("CalendApp", "1.1" if VULN else "1.2"),
    "r3w-instafeed": readme("R3W InstaFeed", "4.3" if VULN else "4.4"),
    "wp-image-uploader": readme("WP Image Uploader", "1.0.1" if VULN else "1.0.2"),
    "stageshow": readme("StageShow", "9.8.6" if VULN else "10.0.3"),
}


def box_office(path, query):
    if VULN:
        action = path + "?" + "&".join(unquote(p) for p in query.split("&") if p)
    else:
        action = path + "?" + quote(query, safe="=&%")
    return (f'<form id=trolley method="post" action="{action}#Anchor_trolley">\n'
            "<div id=stageshow-trolley-container1 name=stageshow-trolley-container1></div></form>\n")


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
        if MODE != "absent" and url.path == f"/wp-content/plugins/{PRODUCT}/readme.txt" and PRODUCT in READMES:
            self._send(200, READMES[PRODUCT], "text/plain")
            return
        if PRODUCT == "stageshow" and MODE not in ("absent", "nopage"):
            page = "/box-office/" if MODE == "plain" else "/book-now/"
            if url.path == "/wp-json/wp/v2/pages" and MODE != "plain":
                link = f"http://{self.headers.get('Host')}{page}"
                content = {"rendered": box_office(page, "")}
                body = json.dumps([{"link": link, "content": content}], separators=(",", ":")).replace("/", "\\/")
                self._send(200, body, "application/json")
                return
            if url.path == page:
                self._send(200, box_office(page, url.query))
                return
        self._send(404, "Not found", "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
