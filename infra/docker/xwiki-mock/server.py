#!/usr/bin/env python3
import html, os, re, ssl, threading, urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("XWIKI_MODE", "patched")
# vuln / vuln_ctx (served under /xwiki only) / patched / passwd (honeypot)
VULN_MODE = MODE in ("vuln", "vuln_ctx")
CTX_ONLY = MODE == "vuln_ctx"

# Honeypot / tarpit mode (TN): every request gets 200 with /etc/passwd + win.ini
# content, so a feed that takes passwd content as its proof would fire here.
HONEYPOT_BODY = (
    "root:x:0:0:root:/root:/bin/bash\n"
    "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
    "; for 16-bit app support\n[fonts]\n[extensions]\n"
)

# The feed's Groovy prints "NOCTIS"+(A+B); the vuln mock computes the sum the
# way Groovy would (no code is run).
ARITH_RE = re.compile(r'println\("NOCTIS"\+\((\d+)\+(\d+)\)\)')

# Real XWiki renders the search text in the feed title: evaluated by the
# vulnerable macro, escaped (operands only, never their sum) once patched.
RSS = """<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0"><channel><title>RSS feed for search on [{}]</title></channel></rss>"""


# CVE-2026-160819: WikiManager.CreateWiki cleanUp step prints wikiId; the vulnerable page lets it
# close the HTML macro and run Groovy (the mock only computes the sum).
VERSION = os.environ.get("XWIKI_VERSION", "16.10.17" if VULN_MODE else "16.10.18")
WIKI_ID_RE = re.compile(r'\A\{\{/html\}\}\s*\{\{async async="false"\}\}\{\{groovy\}\}println\("NOCTIS"\+\((\d+)\+(\d+)\)\)')
PAGE = ('<!DOCTYPE html><html data-xwiki-reference="xwiki:{}"><body><div id="xwikicontent">{}</div>'
        '<div id="xwikiplatformversion">XWiki {}</div></body></html>')


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="application/rss+xml"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if MODE == "passwd":
            self._send(200, HONEYPOT_BODY, "text/plain")
            return
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        params = urllib.parse.parse_qs(parsed.query)

        page_path = path[len("/xwiki"):] if path.startswith("/xwiki/") else path
        if not (CTX_ONLY and page_path == path):
            if page_path == "/bin/login/XWiki/XWikiLogin":
                self._send(200, PAGE.format("XWiki.XWikiLogin", "Log-in", VERSION), "text/html")
                return
            if page_path == "/bin/view/WikiManager/CreateWiki":
                wiki_id = params.get("wikiId", [""])[0]
                m = WIKI_ID_RE.search(wiki_id)
                if VULN_MODE and params.get("step") == ["cleanUp"] and m:
                    content = f"NOCTIS{int(m.group(1)) + int(m.group(2))}"
                else:
                    content = html.escape(wiki_id)
                self._send(200, PAGE.format("WikiManager.CreateWiki", content, VERSION), "text/html")
                return

        solr_paths = ["/bin/get/Main/SolrSearch", "/xwiki/bin/get/Main/SolrSearch"]
        if CTX_ONLY:
            # Standard install: XWiki deployed under the /xwiki context only.
            page_path = path[len("/xwiki"):] if path.startswith("/xwiki/") else path
        if not (CTX_ONLY and page_path == path):
            if page_path == "/bin/login/XWiki/XWikiLogin":
                self._send(200, PAGE.format("XWiki.XWikiLogin", "Log-in", VERSION), "text/html")
                return
            if page_path == "/bin/view/WikiManager/CreateWiki":
                wiki_id = params.get("wikiId", [""])[0]
                m = WIKI_ID_RE.search(wiki_id)
                if VULN_MODE and params.get("step") == ["cleanUp"] and m:
                    content = f"NOCTIS{int(m.group(1)) + int(m.group(2))}"
                else:
                    content = html.escape(wiki_id)
                self._send(200, PAGE.format("WikiManager.CreateWiki", content, VERSION), "text/html")
                return

        solr_paths = ["/xwiki/bin/get/Main/SolrSearch"]
        if path not in solr_paths:
            self._send(404, "Not found", "text/plain")
            return

        text_param = params.get("text", [""])[0]
        m = ARITH_RE.search(text_param)
        if VULN_MODE and "{{groovy}}" in text_param and m:
            title = "}}}" + f"NOCTIS{int(m.group(1)) + int(m.group(2))}"
        else:
            title = html.escape(text_param)
        self._send(200, RSS.format(title))

    def do_POST(self): self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
