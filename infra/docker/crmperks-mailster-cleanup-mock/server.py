#!/usr/bin/env python3
"""WordPress mock for five plugins (CVE-2025-24558/24559/24560/24563/24564).

CMC_MODE: vuln | patched | other | echo (every reply echoes the query raw, never the plugins).
CMC_PRODUCT picks the plugin; CMC_PAGE=none publishes no shortcode page, CMC_PAGE=tickets
only the ticket list page; CMC_SUBDIR serves WordPress under that directory.
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve  # provided by noctis/py-mock-base

MODE = os.environ.get("CMC_MODE", "patched")
PRODUCT = os.environ.get("CMC_PRODUCT", "")
SUBDIR = os.environ.get("CMC_SUBDIR", "")
PAGE = os.environ.get("CMC_PAGE", "main")
VERSION = os.environ.get("CMC_VERSION", "")  # overrides the announced version

# product -> (slug, readme title, vulnerable version, fixed version)
PLUGINS = {
    "helpdesk": ("support-x", "CRM Perks - Wordpress HelpDesk Integration - Zendesk, Freshdesk, HelpScout  ", "1.1.5", "1.1.9"),
    "mailster": ("wp-mailster", "WP Mailster", "1.8.15.0", "1.8.16.0"),
    "awesome": ("awesome-event-booking", "Awesome Event Booking", "2.7.1", "2.7.2"),
    "cleanup": ("cleanup-light", "Cleanup - Directory Listing & Classifieds WordPress Plugin", "1.0.4", "1.0.5"),
    "contact": ("contact-form-with-shortcode", "Contact Form With Shortcode", "4.2.5", "4.2.6"),
}


def readme(product, version):
    title = PLUGINS[product][1]
    if product == "cleanup" and MODE != "vuln":
        title = "cleanup-light listing plugin"
    head = "=== %s ===\nContributors: someone\n" % title
    if product == "awesome":
        # The real package says "Stable tag: trunk" and lists old entries first.
        return head + "Stable tag: trunk\n\n== Changelog ==\n\n= 1.0.0 =\nFirst.\n\n= %s =\nLast.\n" % version
    return head + "Stable tag: %s\n" % version


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        if MODE == "echo":
            if "rest_route" in url.query:
                return self._send(200, '[{"id":7}]', "application/json")
            return self._send(200, "<html><a href=\"%s\">%s</a></html>" % (unquote(url.query), unquote(self.path)))
        path = url.path
        if SUBDIR:
            if not path.startswith(SUBDIR + "/"):
                return self._send(404, "Not found")
            path = path[len(SUBDIR):]
        query = parse_qs(url.query, keep_blank_values=True)
        arg = lambda name: query.get(name, [""])[0]
        if MODE == "other":
            if path.endswith("readme.txt"):
                return self._send(200, "=== Akismet Anti-spam ===\nStable tag: 0.1\n", "text/plain")
            return self._send(200, "<html><body>WordPress</body></html>")
        slug, _, old, new = PLUGINS[PRODUCT]
        if path == "/wp-content/plugins/%s/readme.txt" % slug:
            return self._send(200, readme(PRODUCT, VERSION or (old if MODE == "vuln" else new)), "text/plain")
        # WordPress magic quotes add a backslash, which does not close anything in HTML.
        raw = lambda s: s.replace('"', '\\"') if MODE == "vuln" else html.escape(s, quote=True)
        if path == "/" and "rest_route" in query:
            wanted = {
                ("helpdesk", "main"): "[crm-perks-form",
                ("helpdesk", "tickets"): "[crm-perks-tickets",
                ("cleanup", "main"): "[cleanup_author_directory",
            }.get((PRODUCT, PAGE))
            return self._send(200, '[{"id":7}]' if arg("search") == wanted else "[]", "application/json")
        if path == "/" and arg("page_id") == "7" and PAGE != "none":
            if PRODUCT == "helpdesk":
                alert = ""
                if "vx_type" in query and "vx_msg" in query:
                    alert = '<div class="vx_alert_msg vx_alert_msg_%s">%s</div>' % (raw(arg("vx_type")), raw(arg("vx_msg")))
                return self._send(200, alert + '\n<form method="post" class="vx_support_form"></form>')
            if PRODUCT == "cleanup":
                if MODE != "vuln":
                    return self._send(200, "<p>[cleanup_author_directory]</p>")
                return self._send(200, '<link rel="stylesheet" href="/wp-content/plugins/cleanup-light/admin/files/css/directory.css">\n'
                                  '<input type="text" name="user_name_search" value="%s" class="form-control ">' % raw(arg("user_name_search")))
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
