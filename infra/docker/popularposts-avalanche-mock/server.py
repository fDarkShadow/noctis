#!/usr/bin/env python3
"""WordPress Popular Posts, Quiz Maker, Avada Builder and Ivanti Avalanche mock (lot 2456).

MOCK_MODE:
  wpp_vuln (7.1.0, renders a shortcode sent in id), wpp_patched (7.2.0, id refused), wpp_noroute (7.1.0, route
  refused: version only), wpp_home (7.1.0 seen only through the home page assets), wpp_echo (patched, echoes the
  decoded request), wpp_other (another plugin's readme),
  wpp_inline (7.1.0, readme blocked, assets bundled: only the plugin's inline style on the home page)
  qm_vuln (Business 8.8.0), qm_asset (Developer 21.8.0, home assets only), qm_patched (8.8.1), qm_free (6.6.0),
  qm_other
  ab_vuln (3.11.13), ab_patched (3.11.14), ab_pot (3.11.13, translation template only), ab_other
  av_vuln (6.4.6), av_patched (6.4.7), av_other
"""
import json
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("MOCK_MODE", "wpp_patched")
WPP = "/wp-content/plugins/wordpress-popular-posts/"
QM = "/wp-content/plugins/quiz-maker/"
AB = "/wp-content/plugins/fusion-builder/"


def readme(name, version):
    return "=== %s ===\nContributors: noctis\nStable tag: %s\n" % (name, version)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _missing(self):
        self._send(404, "Not found", "text/plain")

    def _wpp(self, url, query):
        version = "7.2.0" if MODE in ("wpp_patched", "wpp_echo") else "7.1.0"
        route = query.get("rest_route", [""])[0] or url.path.replace("/wp-json", "", 1)
        if route == "/wordpress-popular-posts/v2/views/1":
            if MODE == "wpp_noroute":
                return self._send(403, '{"code":"rest_forbidden"}', "application/json")
            ident = query.get("id", ["1"])[0]
            if MODE == "wpp_echo":
                return self._send(200, "Request: " + unquote(self.path))
            if version == "7.2.0" and not ident.isdigit():
                return self._send(400, '{"code":"rest_invalid_param"}', "application/json")
            text = "0 views"
            m = re.search(r'\[caption id="(noctis[0-9a-f]+)"', ident)
            if m:
                text += ('<figure id="%s" style="width: 10px" class="wp-caption alignnone">y<figcaption '
                         'class="wp-caption-text">x</figcaption></figure>' % m.group(1))
            return self._send(200, json.dumps({"text": text}).replace("/", "\\/"), "application/json")
        if url.path == WPP + "readme.txt" and MODE not in ("wpp_home", "wpp_inline"):
            if MODE == "wpp_other":
                return self._send(200, readme("Some Other Plugin", "1.0.0"), "text/plain")
            return self._send(200, readme("WordPress Popular Posts", version), "text/plain")
        if url.path == "/" and MODE == "wpp_inline":
            return self._send(200, '<style id="wpp-loading-animation-styles"></style>')
        if url.path == "/" and MODE != "wpp_other":
            return self._send(200, '<script src="%sassets/js/wpp.min.js?ver=%s"></script>' % (WPP, version))
        return self._missing()

    def _qm(self, url):
        if url.path == QM + "readme.txt" and MODE in ("qm_vuln", "qm_patched", "qm_free", "qm_other"):
            name, version = {"qm_vuln": ("Quiz Maker", "8.8.0"), "qm_patched": ("Quiz Maker", "8.8.1"),
                             "qm_free": ("Quiz Maker", "6.6.0"), "qm_other": ("Some Other Plugin", "8.8.0")}[MODE]
            return self._send(200, readme(name, version), "text/plain")
        if url.path == "/" and MODE == "qm_asset":
            return self._send(200, '<script src="%spublic/js/quiz-maker-public.js?ver=21.8.0"></script>' % QM)
        return self._missing()

    def _ab(self, url):
        if url.path == AB + "readme.txt" and MODE in ("ab_vuln", "ab_patched", "ab_other"):
            name, version = {"ab_vuln": ("Avada Builder", "3.11.13"), "ab_patched": ("Avada Builder", "3.11.14"),
                             "ab_other": ("Some Other Plugin", "1.0.0")}[MODE]
            return self._send(200, readme(name, version), "text/plain")
        if url.path == AB + "languages/fusion-builder.pot" and MODE == "ab_pot":
            return self._send(200, 'msgid ""\nmsgstr ""\n"Project-Id-Version: Avada Builder 3.11.13\\n"\n', "text/plain")
        return self._missing()

    def do_GET(self):
        url = urlsplit(self.path)
        if MODE.startswith("wpp_"):
            return self._wpp(url, parse_qs(url.query))
        if MODE.startswith("qm_"):
            return self._qm(url)
        if MODE.startswith("ab_"):
            return self._ab(url)
        if url.path == "/AvalancheWeb/login.jsf" and MODE in ("av_vuln", "av_patched", "av_other"):
            title = "Another console" if MODE == "av_other" else "Avalanche - User Login"
            version = os.environ.get("MOCK_AV_VERSION") or ("6.4.7.160" if MODE == "av_patched" else "6.4.6.102")
            return self._send(200, '<html><head><title>%s</title><link rel="stylesheet" '
                                   'href="/AvalancheWeb/css/login.css?v=%s"/></head></html>' % (title, version))
        return self._missing()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
