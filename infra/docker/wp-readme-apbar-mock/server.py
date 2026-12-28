#!/usr/bin/env python3
"""WordPress mock of Alphabetic Pagination: its readme.txt and the letter bar of the front page.

WPM_PATH/WPM_BODY  readme.txt path and content, served under WPM_PREFIX
AP_MODE            "vuln" (3.2.1: parameter names decoded into the inline script); "patched" (3.2.2: escaped)
AP_BAR             "off": bar not printed; "echo": another page that echoes the query, without any bar
AP_README          "hidden": readme.txt refused
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote_plus, urlsplit

from mocklib import serve

PATH = os.environ.get("WPM_PATH", "")
BODY = os.environ.get("WPM_BODY", "").replace("\\n", "\n")
PREFIX = os.environ.get("WPM_PREFIX", "")
MODE = os.environ.get("AP_MODE", "patched")
BAR = os.environ.get("AP_BAR", "")
README = os.environ.get("AP_README", "")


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

    def _page(self, query):
        head = "<!DOCTYPE html><html><head></head><body><div id=\"content\"></div>"
        if BAR == "echo":
            return head + unquote_plus(query) + "</body></html>"
        if BAR == "off":
            return head + "</body></html>"
        params = []
        for part in filter(None, query.split("&")):
            name, _, value = part.partition("=")
            name = unquote_plus(name)
            if MODE == "patched":
                name = re.sub(r"[<>\"']", "", name)
            else:
                name = name.replace("</script", "</\\u0073cript")  # WordPress 7
            params.append(name + "=" + value)
        params.append("ap=a")
        link = "/?" + "&".join(params)
        return (head + "<script>jQuery(document).ready(function($){$(\"#content\").prepend("
                "'<ul class=\"ap_english  ap_pagination case_U\"><li class=\"ap_a\"><a href=\""
                + link + "\">a</a></li></ul>');});</script></body></html>")

    def do_GET(self):
        url = urlsplit(self.path)
        if url.path == PREFIX + PATH and not README:
            self._send(200, BODY, "text/plain; charset=UTF-8")
        elif url.path == PREFIX + "/":
            self._send(200, self._page(url.query))
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
