#!/usr/bin/env python3
"""WordPress mock: public readme.txt / style.css and the reflecting pages of a few plugins and themes.

WPM_PATH/WPM_BODY  version file path and content, served under WPM_PREFIX
WPM_SINK           "videos" (search widget), "videos-page" (shortcode page), "aeb" (sign-up page),
                   "aeb-page" (renamed sign-up page), "gravel" (search heading), "echo" (another site
                   echoing the query), empty (no reflecting page)
WPM_MODE           "vuln" or "patched" (escaped output)
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote_plus, urlsplit

from mocklib import serve

PATH = os.environ.get("WPM_PATH", "")
BODY = os.environ.get("WPM_BODY", "").replace("\\n", "\n")
PREFIX = os.environ.get("WPM_PREFIX", "")
SINK = os.environ.get("WPM_SINK", "")
MODE = os.environ.get("WPM_MODE", "patched")


def shown(value, slashes):
    """The value as the page prints it (WordPress adds slashes to request data)."""
    if MODE == "patched":
        return html.escape(value, quote=True)
    return value.replace('"', '\\"') if slashes else value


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

    def _page(self, inner):
        self._send(200, "<!DOCTYPE html><html><head></head><body>" + inner + "</body></html>")

    def _rest(self, args):
        wanted = {"videos-page": ("[videos", 8), "aeb-page": ("[wpeb_checkout", 4)}.get(SINK)
        found = wanted and args.get("search", [""])[0] == wanted[0]
        self._send(200, '[{"id":%d}]' % wanted[1] if found else "[]", "application/json; charset=UTF-8")

    def do_GET(self):
        url = urlsplit(self.path)
        if url.path == PREFIX + PATH:
            self._send(200, BODY, "text/plain; charset=UTF-8")
            return
        if url.path != PREFIX + "/":
            self._send(404, "Not found")
            return
        args = parse_qs(url.query)

        def arg(name):
            return args.get(name, [None])[0]

        if arg("rest_route") == "/wp/v2/pages":
            self._rest(args)
        elif SINK == "echo":
            self._page(unquote_plus(url.query))
        elif SINK == "videos" and arg("vsrch") is not None:
            self._page('<div class="video-search-widget"><input type="text" value="%s" name="vsrch"></div>'
                       % shown(arg("vsrch"), True))
        elif SINK == "videos-page" and arg("page_id") == "8" and arg("vsrch_adv") is not None:
            self._page('<div class="video-search-widget"><input type="text" value="%s" name="vsrch_adv"></div>'
                       % shown(arg("vsrch_adv"), True))
        elif ((SINK == "aeb" and arg("pagename") == "sign-up") or (SINK == "aeb-page" and arg("page_id") == "4")) \
                and arg("event_id") is not None:
            self._page('<form id="event_checkout" method="post"><input type="hidden" name="event_id" value="%s" />'
                       "</form>" % shown(arg("event_id"), False))
        elif SINK == "gravel" and arg("s") is not None:
            self._page('<style>@import url( /wp-content/themes/gravel/style.css );</style>'
                       '<h2 class="info">You are searching on "%s".</h2>' % shown(arg("s"), False))
        elif SINK.startswith("aeb") and SINK != "aeb" and arg("pagename"):
            self._send(404, "Not found")
        else:
            self._page("<p>Welcome</p>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
