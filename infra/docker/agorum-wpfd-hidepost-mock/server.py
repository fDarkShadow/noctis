#!/usr/bin/env python3
"""Agorum core SSO page, WP File Download search action and three plugin readmes."""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, unquote_plus, urlsplit
from mocklib import serve

# vuln | patched | other (readmes and assets of something else) | echo (every page prints its
# query) | escaped (old WP File Download release whose search page escapes the value)
# | honeypot (every reply repeats the request, raw then decoded) | dump (every reply lists the
# decoded parameters) -- neither of the last two is a WordPress
MODE = os.environ.get("AGWP_MODE") or os.environ.get("AGWP_BASE", "patched")
PLUGINS = {
    "martins-free-and-easy-ad-network-get-more-visitors": (
        "LexonAds: Get Free Traffic to Your Website & Traffic Exchange", "1.0.11", "1.0.12"),
    "hidepost": ("HidePost", "2.3.8", "2.3.9"),
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _repeat(self, body):
        """Replies of the two non-WordPress echo servers."""
        if MODE == "dump":
            pairs = parse_qs(urlsplit(self.path).query)
            pairs.update(parse_qs(body))
            text = "".join("[%s] => %s\n" % (k, unquote(v[0])) for k, v in pairs.items())
        else:
            raw = "%s\n%s\n%s" % (self.requestline, self.headers, body)
            text = raw + "\n" + html.unescape(unquote_plus(unquote(raw)))
        # A "wpfd-" name of its own: only the request-repetition check of the feed rejects the honeypot.
        css = "wpfd-decoy" if MODE == "honeypot" else "dump"
        return self._send(200, '<html><pre class="%s">%s</pre></html>' % (css, text))

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if MODE in ("honeypot", "dump"):
            return self._repeat("")
        url = urlsplit(self.path)
        name = parse_qs(url.query).get("userName", [""])[0]
        if MODE == "echo":
            return self._send(200, "<html><script>x(\"%s\")</script></html>" % name)
        if url.path == "/roiwebui/roiwebui_module/BeginSSOLogin.jsp" and MODE != "other":
            if MODE == "patched":
                name = name.replace("\\", "\\\\").replace('"', '\\"')
            return self._send(200, '<html><head><script>function go(){login("%s");}</script></head></html>' % name)
        if url.path == "/":
            version = "6.2.6" if MODE == "patched" else "6.2.5"
            plugin = "another-plugin" if MODE == "other" else "wp-file-download"
            return self._send(200, '<html><head><meta name="generator" content="WordPress 6.8" />'
                              '<link href="/wp-content/plugins/%s/app/site/assets/css/front.css?ver=%s" rel="stylesheet" />'
                              "</head></html>" % (plugin, version))
        for slug, (title, old, new) in PLUGINS.items():
            if url.path == "/wp-content/plugins/%s/readme.txt" % slug:
                if MODE == "other":
                    title = "Another Plugin"
                version = new if MODE == "patched" else old
                return self._send(200, "=== %s ===\nStable tag: %s\n" % (title, version), "text/plain")
        if url.path == "/wp-content/plugins/esselinknu-settings/readme.txt":
            title = "Another Plugin" if MODE == "other" else "Esselink.nu Settings"
            body = "=== %s ===\nStable tag: trunk\n\n== Changelog ==\n\n= 2.21 =\n* Fix.\n\n= 4.6 =\n* Change.\n" % title
            if MODE == "patched":
                body += "\n= 4.7 =\n* Fix.\n"
            return self._send(200, body, "text/plain")
        self._send(404, "Not found")

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length).decode("utf-8", "replace")
        if MODE in ("honeypot", "dump"):
            return self._repeat(raw)
        if MODE == "echo":
            return self._send(200, '<div class="wpfd">%s</div>' % raw)
        form = parse_qs(raw)
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        if (url.path == "/wp-admin/admin-ajax.php" and query.get("action") == ["wpfd"]
                and query.get("task") == ["search.display"] and MODE != "other"):
            columns = unquote(form.get("theme_column", [""])[0])
            if MODE in ("patched", "escaped"):
                columns = html.escape(columns, quote=True)
            return self._send(200, '<div class="wpfd-results"><input type="hidden" name="theme_column" value="%s"></div>' % columns)
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
