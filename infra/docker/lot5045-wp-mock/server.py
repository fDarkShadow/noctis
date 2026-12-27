#!/usr/bin/env python3
# Mock for the Gallery Album, Sticky Anything, Add Shortcodes Actions And Filters, Weekly Class Schedule and
# Appointment Calendar tests (CVE-2024-30550, -30551, -30558, -31084, -30561). LOT_PRODUCT picks the plugin,
# LOT_MODE the build. LOT_VARIANT=other answers another plugin's readme at the same path (and still echoes
# the form), LOT_VARIANT=noform hides the booking form.
import html
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

VULN = os.environ.get("LOT_MODE", "patched") == "vuln"
PRODUCT = os.environ.get("LOT_PRODUCT", "gallery")
VARIANT = os.environ.get("LOT_VARIANT", "")

# product -> (slug, readme title, contributors, affected release, later release)
PLUGINS = {
    "gallery": ("gallery-album", "Gallery - Image and Video Gallery with Thumbnails", "wpdevart", "2.0.3", "2.1.3"),
    "sticky": ("toast-stick-anything", "Sticky Anything", "aaronj1998, davros20", "2.1.5", "2.1.6"),
    "shortcodes": ("add-actions-and-filters", "Add Shortcodes Actions And Filters", "msimpson", "2.10", "2.11"),
    "schedule": ("weekly-class-schedule", "Weekly Class Schedule", "ty_pwd", "3.19", "3.20"),
    "calendar": ("appointment-calendar", "Appointment Calendar", "a.ankit, FARAZFRANK", "2.9.6", "2.9.7"),
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def reply(self, code, body, content_type="text/html"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        slug, title, contributors, affected, later = PLUGINS[PRODUCT]
        path = urlsplit(self.path).path
        if path == f"/wp-content/plugins/{slug}/readme.txt":
            if VARIANT == "other":
                return self.reply(200, "=== Another Plugin ===\nStable tag: 1.0\n", "text/plain")
            version = affected if VULN else later
            return self.reply(200, f"=== {title} ===\nContributors: {contributors}\nStable tag: {version}\n", "text/plain")
        if PRODUCT == "calendar" and self.path == "/":
            return self.reply(200, '<a href="/?page_id=4">Book</a>')
        if PRODUCT == "calendar" and self.path == "/?page_id=4":
            return self.reply(200, "<p>Book an appointment</p>")
        self.reply(404, "Not found")

    def do_POST(self):
        form = parse_qs(self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8", "replace"))
        if PRODUCT != "calendar" or self.path != "/?page_id=4" or VARIANT == "noform" or "getdate" not in form:
            return self.reply(200, "<p>Welcome</p>")
        service = form.get("service", [""])[0]
        if not VULN:
            service = html.escape(service)
        self.reply(200, f"<label> Available Time For {service} On:\n 2030-01-02</label>")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
