#!/usr/bin/env python3
"""WordPress with CGM Event Calendar (CVE-2025-31462) or NanoSupport (CVE-2025-31461).
WPX_MODE vuln|patched (patched escapes the output; its readme announces a later release).
WPX_PRODUCT cgm|nano. WPX_PREFIX: subdirectory. WPX_VARIANT: "noform" (the page is not reachable, readme only)
"postblocked" (the form
is served but the POST is refused, as by a firewall) or "other" (unrelated site that echoes its input).
"""
import html
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

VULN = os.environ.get("WPX_MODE", "patched") == "vuln"
PRODUCT = os.environ.get("WPX_PRODUCT", "cgm")
PREFIX = os.environ.get("WPX_PREFIX", "")
VARIANT = os.environ.get("WPX_VARIANT", "")
CGM = PRODUCT == "cgm"
SLUG = "cgm-event-calendar" if CGM else "nanosupport"
PAGE = PREFIX + ("/events/" if CGM else "/open-a-ticket/")
README = PREFIX + "/wp-content/plugins/%s/readme.txt" % SLUG


def calendar(raw_query):
    links = ""
    for part in raw_query.split("&"):
        key, _, value = part.partition("=")
        key, value = unquote(key), unquote(value)
        if key in ("date", "display", "view", "tagid", "entry", ""):
            continue
        # WordPress adds backslashes to quotes in $_GET
        value = value.replace('"', '\\"')
        if not VULN:
            key, value = html.escape(key), html.escape(value)
        links += "%s=%s&" % (key, value)
    return ('<div id="calendar_month"><div class="large_calendar_month"><span class="large_calender_title">'
            '<a href="http://wp.example/events/?%sdate=2026/12">December&nbsp;2026</a></span></div></div>' % links)


def ticket_form(subject):
    if not VULN:
        subject = html.escape(subject)
    return ('<div id="nanosupport-add-ticket" class="nano-support-ticket"><form method="post">'
            '<input type="text" class="ns-form-control" name="ns_ticket_subject" id="ns-ticket-subject" '
            'placeholder="Subject in brief" value="%s" required></form></div>' % subject)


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

    def _handle(self, posted):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        page = url.path == PAGE or (CGM and url.path == PREFIX + "/" and query.get("page_id") == ["calendar"])
        if VARIANT == "other":
            echoed = posted.get("ns_ticket_subject", [unquote(url.query)])[0]
            self._send(200, "<html><body>You asked for: %s</body></html>" % echoed)
        elif url.path == PREFIX + "/" and query.get("rest_route") == ["/wp/v2/pages"]:
            pages = [] if VARIANT == "noform" else [{"link": "http://wp.example" + PAGE}]
            self._send(200, json.dumps(pages, separators=(",", ":")).replace("/", "\\/"), "application/json")
        elif page and VARIANT != "noform":
            if CGM:
                self._send(200, calendar(url.query))
            else:
                self._send(200, ticket_form(posted.get("ns_ticket_subject", [""])[0]))
        elif url.path == README:
            name = "CGM Event Calendar" if CGM else "NanoSupport \u2014 Support Ticketing"
            version = ("0.8.5" if VULN else "0.8.6") if CGM else ("0.6.0" if VULN else "0.6.1")
            self._send(200, "\ufeff=== %s ===\nStable tag: %s\n" % (name, version), "text/plain")
        else:
            self._send(404, "Not found")

    def do_GET(self):
        self._handle({})

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        if VARIANT == "postblocked":
            self.rfile.read(length)
            self._send(403, "Forbidden")
            return
        self._handle(parse_qs(self.rfile.read(length).decode("utf-8", "replace")))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
