#!/usr/bin/env python3
import os
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("CALIBRE_BROWSE_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if not self.path.startswith("/browse/book/"):
            self._send(404, "Not found")
            return
        book = urllib.parse.unquote(self.path[len("/browse/book/"):]).replace("&quot;", '"')
        if MODE == "other":
            self._send(200, "<html><body>No page at " + book + "</body></html>")
        elif MODE == "vuln" or book.isdigit():
            self._send(200, "<!DOCTYPE html>\n<html><head>\n"
                       "<meta http-equiv=\"refresh\" content='0;url=/#book_id=" + book + "&amp;panel=book_details'>\n"
                       "<script language=\"javascript\">window.location.href = \"/#book_id=" + book
                       + "&panel=book_details\"</script>\n</head></html>\n")
        else:
            self.send_response(301)
            self.send_header("Location", "/")
            self.send_header("Content-Length", "0")
            self.end_headers()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
