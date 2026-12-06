#!/usr/bin/env python3
"""AIOCP (All In One Control Panel) mock — cp_html2xhtmlbasic.php page RFI (CVE-2009-4747).

AIOCP 1.4.001 public/code/cp_html2xhtmlbasic.php loads the document named by
"page" with no check (exploit-db 10057: ?page=http://www.example.com/shell.php)
and returns it converted to XHTML Basic. The 1.4.001 sources are no longer
downloadable, so the mock covers both ways the page can be loaded.

AIOCP_MODE:
  vuln        include($page), PHP >= 5.2 with allow_url_include = On: a data:
              URL runs its PHP code, an http:// URL is fetched and included.
  fetch       the page is read (file_get_contents) and echoed, never run: a
              data: URL's decoded content is returned as text (PHP tags dropped
              by the XHTML conversion), an http:// URL is fetched and returned.
  php4silent  include($page) on PHP 4 (no data: wrapper, http:// fetched through
              allow_url_fopen) with display_errors = Off: only the OOB fetch shows it.
  patched     hardened copy: page must name a local page, anything else gets a
              plain error, nothing is loaded.
  reflect     another application echoing its raw query string on every page.
AIOCP_DIR: install folder (default /aiocp).
"""
import base64
import hashlib
import html
import os
import re
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("AIOCP_MODE", "patched")
AIOCP_DIR = os.environ.get("AIOCP_DIR", "/aiocp").rstrip("/")
SCRIPT = "/var/www/html" + AIOCP_DIR + "/public/code/cp_html2xhtmlbasic.php"

SNIPPET = re.compile(r"<\?php echo md5\((\d+)\*(\d+)\);exit;\?>")
FOOTER = '<div class="footer">Powered by Tecnick.com AIOCP</div>'


def warn(target, reason):
    esc = html.escape(target, quote=False)
    return (
        "<br />\n<b>Warning</b>:  include(%s) [<a href='function.include'>function.include</a>]: "
        "failed to open stream: %s in <b>%s</b> on line <b>42</b><br />\n" % (esc, reason, SCRIPT)
    )


def fetch(url):
    try:
        with urllib.request.urlopen(url, timeout=5) as r:  # allow_url_fopen
            return r.read(8192).decode("latin-1", "replace")
    except Exception:
        return None


def decode_data_url(url):
    """PHP data: wrapper (RFC 2397), plain or ;base64."""
    head, _, payload = url[5:].partition(",")
    if head.lower().endswith(";base64"):
        try:
            return base64.b64decode(payload).decode("latin-1", "replace")
        except Exception:
            return None
    return urllib.parse.unquote(payload)


def run_included(text):
    """What PHP prints when it includes `text` (only our probe snippet is run)."""
    m = SNIPPET.search(text)
    if m:
        return text[: m.start()] + hashlib.md5(str(int(m.group(1)) * int(m.group(2))).encode()).hexdigest()
    return text


def load(page):
    low = page.lower()
    if MODE == "vuln":
        if low.startswith("data:"):
            text = decode_data_url(page)
            return warn(page, "no suitable wrapper could be found") if text is None else run_included(text)
        if low.startswith(("http://", "https://")):
            body = fetch(page)
            return warn(page, "HTTP request failed!") if body is None else run_included(body)
        return warn(page, "No such file or directory")
    if MODE == "fetch":
        if low.startswith("data:"):
            text = decode_data_url(page) or ""
        elif low.startswith(("http://", "https://")):
            text = fetch(page) or ""
        else:
            text = ""
        # XHTML conversion: PHP processing instructions are dropped.
        return re.sub(r"<\?.*?\?>", "", text, flags=re.S)
    if MODE == "php4silent":
        if low.startswith(("http://", "https://")):
            body = fetch(page)
            return "" if body is None else run_included(body)
        return ""
    return ""


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode("latin-1", "replace")
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parsed = urllib.parse.urlsplit(self.path)
        q = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)

        if MODE == "reflect":
            self._send(200, "<html><body>Unknown page %s<br>page=%s</body></html>"
                       % (html.escape(self.path), html.escape(q.get("page", [""])[0])))
            return

        if parsed.path == AIOCP_DIR + "/public/code/cp_dpage.php":
            self._send(200, "<html><head><title>AIOCP</title></head><body>" + FOOTER + "</body></html>")
            return

        if parsed.path != AIOCP_DIR + "/public/code/cp_html2xhtmlbasic.php":
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")
            return

        page = q.get("page", [""])[0]
        if MODE == "patched":
            if not re.fullmatch(r"cp_[a-z0-9_]+\.php", page):
                self._send(200, "<html><body>ERROR: invalid page</body></html>")
                return
            self._send(200, "<html><body>" + FOOTER + "</body></html>")
            return

        self._send(200, load(page))

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
