#!/usr/bin/env python3
# WordPress sites carrying one helpdesk or messaging plugin of CVE-2024-13568/13600/13604/13606/13611.
# MOCK_PRODUCT selects the plugin. MOCK_MODE:
#   vuln     affected version, attachment directory browsable
#   closed   affected version, directory listing turned off (only the version can tell)
#   referer  affected version of KB Support, files refused unless the Referer names the site
#   patched  fixed version, listing blocked the way the fixed release does it
#   exposed  no readme, directory browsable
# MOCK_VARIANT: other (another plugin under the same path, no directory), catchall (every path answers a
# listing of the requested path), empty (listing with no entry), hotlink (every upload needs a Referer), norest (no REST index).
# MOCK_PREFIX: sub-directory install.
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit
from mocklib import serve

PRODUCT = os.environ.get("MOCK_PRODUCT", "fluent-support")
MODE = os.environ.get("MOCK_MODE", "patched")
VARIANT = os.environ.get("MOCK_VARIANT", "")
PREFIX = os.environ.get("MOCK_PREFIX", "")

TITLE, BAD, GOOD, DIRS = {
    "fluent-support": ("Fluent Support - Helpdesk & Customer Support Ticket System", "1.8.5", "1.8.6",
                       {"fluent-support": ["temp_files/", "ticket_1/"]}),
    "majestic-support": ("Majestic Support - The Leading-Edge Help Desk & Customer Support Plugin", "1.0.5", "1.0.6",
                         {"majesticsupportdata": ["attachmentdata/"],
                          "majesticsupportdata/attachmentdata/ticket": ["PoRapnX/"]}),
    "kb-support": ("KB Support - Customer Support Ticket & Helpdesk Plugin, Knowledge Base Plugin", "1.7.4", "1.7.5",
                   {"kbs": ["2026/"]}),
    "js-support-ticket": ("JS Help Desk - The Ultimate Help Desk & Support Plugin", "2.8.8", "2.8.9",
                          {"jssupportticketdata": ["attachmentdata/"],
                           "jssupportticketdata/attachmentdata/ticket": ["ngEJomD/"]}),
    "bp-better-messages": ("Better Messages - Live Chat for WordPress", "2.6.9", "2.7.0",
                           {"bp-better-messages": ["7hekkn50gj3nicbsszr6.pdf"]}),
}[PRODUCT]
VERSION = GOOD if MODE == "patched" else BAD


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

    def _listing(self, path, entries):
        links = "".join(f'<li><a href="{e}"> {e}</a></li>\n' for e in entries)
        self._send(200, f'<html><head><title>Index of {path.rstrip("/")}</title></head><body>\n'
                        f'<a href="?C=N;O=D">Name</a><ul><li><a href="/">Parent Directory</a></li>\n{links}</ul></body></html>\n')

    def do_GET(self):
        url = urlsplit(self.path)
        path = url.path
        if VARIANT == "catchall":
            return self._listing(path, ["temp_files/", "ticket_1/", "PoRapnX/", "2026/", "a.pdf"])
        home = f"http://{self.headers.get('Host', 'localhost')}{PREFIX}"
        if path == f"{PREFIX}/" and url.query == "rest_route=/" and VARIANT != "norest":
            return self._send(200, '{"name":"Lab","home":"%s"}' % home.replace("/", "\\/"), "application/json")
        if path == f"{PREFIX}/wp-content/plugins/{PRODUCT}/readme.txt":
            if MODE == "exposed":
                return self._send(404, "Not found")
            title = "Some Other Product" if VARIANT == "other" else TITLE
            return self._send(200, f"=== {title} ===\nContributors: x\nStable tag: {VERSION}\n\n"
                                   f"== Changelog ==\n\n= {VERSION} =\n* Update.\n", "text/plain")
        uploads = f"{PREFIX}/wp-content/uploads/"
        if not path.startswith(uploads):
            return self._send(404, "Not found")
        rel = path[len(uploads):]
        referer_ok = (self.headers.get("Referer") or "").split("://", 1)[-1].startswith(home.split("://", 1)[1])
        if VARIANT == "hotlink" and not referer_ok:
            return self._send(403, "Forbidden")
        if VARIANT == "other":
            return self._send(404, "Not found")
        top = next(iter(DIRS)).split("/")[0]
        inside = rel.split("/")[0] == top
        if inside and MODE == "referer" and not referer_ok:
            return self._send(403, "Forbidden")
        if rel.rstrip("/") in DIRS and rel.endswith("/"):
            if MODE in ("vuln", "exposed"):
                return self._listing(path, [] if VARIANT == "empty" else DIRS[rel.rstrip("/")])
            if MODE == "patched" and PRODUCT in ("majestic-support", "js-support-ticket", "bp-better-messages"):
                return self._send(200, "")
            return self._send(403, "Forbidden")
        if inside and MODE == "patched" and PRODUCT in ("fluent-support", "kb-support"):
            return self._send(403, "Forbidden")
        return self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
