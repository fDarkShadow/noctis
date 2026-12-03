#!/usr/bin/env python3
"""Mock for YaBB 1 GOLD SP 1.3.2 — reflected XSS in YaBB.pl action=imsend (CVE-2004-2402).

The forum lives at /yabb/YaBB.pl (one of the install paths the feed tries).
vuln:    YaBB 1 Gold SP 1.3.2 — the instant-message send form copies the `to`
         query parameter verbatim into the recipient <input> value, so
         `to="><script>x</script>` breaks out of the attribute.
patched: a fixed YaBB release — same page, same footer, but `to` is
         HTML-escaped before it is written into the form.
Both:    YaBB.pl without action serves the board index with the
         "Powered by YaBB" footer; anything else is a 404.
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote
from mocklib import serve

VULN_MODE = os.environ.get("YABB_MODE", "patched") == "vuln"
FORUM = "/yabb/YaBB.pl"
VERSION = "YaBB 1 Gold - SP 1.3.2" if VULN_MODE else "YaBB 1 Gold - SP 1.4"

FOOTER = (
    '<div class="copyright"><a href="http://www.yabbforum.com" target="_blank">'
    f"Powered by {VERSION}</a><br>Forum software copyright &copy; 2000-2004 "
    "Yet another Bulletin Board</div>"
)


def page(title, body):
    return (
        "<html><head><title>" + title + "</title></head><body>"
        + body + FOOTER + "</body></html>\n"
    )


def parse_query(qs):
    # YaBB separates parameters with ';' (and accepts '&').
    params = {}
    for part in qs.replace("&", ";").split(";"):
        if "=" in part:
            k, v = part.split("=", 1)
            params[unquote(k)] = unquote(v.replace("+", " "))
    return params


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path, _, qs = self.path.partition("?")
        if path != FORUM:
            self._send(404, "<html><body><h1>Not Found</h1></body></html>\n")
            return
        params = parse_query(qs)
        if params.get("action") == "imsend":
            to = params.get("to", "")
            if not VULN_MODE:
                to = html.escape(to, quote=True)
            form = (
                '<form action="' + FORUM + '?action=imsend2" method="post">'
                '<table><tr><td><b>To:</b></td><td><input type="text" name="to" '
                'value="' + to + '" size="20"></td></tr>'
                '<tr><td><b>Subject:</b></td><td><input type="text" name="subject"></td></tr>'
                '<tr><td colspan="2"><textarea name="message" rows="8" cols="60"></textarea>'
                '</td></tr></table><input type="submit" value="Send"></form>'
            )
            self._send(200, page("Noctis Forum - Send Instant Message", form))
            return
        self._send(200, page(
            "Noctis Forum - Index",
            "<h2>Noctis Forum</h2><table><tr><td>General Discussion</td>"
            "<td>12 Posts</td></tr></table>",
        ))

    def do_POST(self): self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
