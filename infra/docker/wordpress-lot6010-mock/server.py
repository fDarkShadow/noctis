#!/usr/bin/env python3
"""WordPress mock for lot 6010: plugin readme.txt and versioned front-end assets."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

VULN_MODE = os.environ.get("MOCK_MODE", "patched") == "vuln"
PRODUCT = os.environ.get("MOCK_PRODUCT", "")
# "": real readme; "other": another plugin's readme at that path; "catchall": one page for every path;
# "noreadme": versioned assets on the home page only; "libsonly": only bundled libraries are versioned
VARIANT = os.environ.get("MOCK_VARIANT", "")

PRODUCTS = {
    "postsmtp": {
        "slug": "post-smtp",
        "title": "Post SMTP - WordPress SMTP Plugin with Email Logs",
        "vuln": "3.0.2",
        "patched": "3.1.0"
    },
    "linkfixer": {
        "slug": "permalink-finder",
        "title": "Link Fixer",
        "vuln": "3.4",
        "patched": "3.5"
    },
    "formcraft": {
        "slug": "formcraft3",
        "title": "FormCraft - Premium WordPress Form Builder",
        "vuln": "3.9.11",
        "patched": "3.9.12"
    },
    "yaysmtp": {
        "slug": "yaysmtp",
        "title": "YaySMTP and Email Logs: Amazon SES, SendGrid, Outlook",
        "vuln": "2.6.2",
        "patched": "2.6.3"
    },
    "sendgrid": {
        "slug": "smtp-sendgrid",
        "title": "SMTP for SendGrid - YaySMTP",
        "vuln": "1.4",
        "patched": "1.5"
    }
}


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
        p = PRODUCTS[PRODUCT]
        ver = p["vuln"] if VULN_MODE else p["patched"]
        base = "/wp-content/plugins/%s/" % p["slug"]
        if VARIANT == "catchall":
            return self._send(200, "<html><body>Welcome, version %s</body></html>" % ver)
        path = self.path.split("?")[0]
        if path == base + "readme.txt" and VARIANT in ("", "other"):
            title = "Some Other Plugin" if VARIANT == "other" else p["title"]
            return self._send(200, "=== %s ===\nContributors: x\nStable tag: %s\n\n== Changelog ==\n\n"
                              "= %s =\n* Release\n" % (title, ver, ver), "text/plain")
        if path == "/":
            tags = ['<script src="/wp-includes/js/jquery/jquery.min.js?ver=3.7.1"></script>']
            if VARIANT == "noreadme":
                tags += ['<link href="%sdist/formcraft-common.css?ver=%s">' % (base, ver),
                         '<script src="%sdist/form.js?ver=%s"></script>' % (base, ver)]
            if VARIANT == "libsonly":
                tags += ['<script src="%sassets/vendor/select2.min.js?ver=3.5.0"></script>' % base,
                         '<link href="%sassets/jquery-ui.min.css?ver=3.5.0">' % base]
            return self._send(200, "<html><head>%s</head><body>Site</body></html>" % "".join(tags))
        return self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
