#!/usr/bin/env python3
"""Mock for a web app embedding the malicious polyfill.io CDN
(CVE-2024-38526 pdoc --math / CVE-2024-38537 Fides) — feed
tests/vulnerabilities/polyfill/malicious-polyfill-cdn.yaml.

Both modes redirect `/` to a pdoc-style `/docs/index.html` page (exercises the
feed's redirect following).
- vuln: the page loads polyfill.min.js from https://polyfill.io, exactly as
  pdoc < 14.5.1 rendered with `--math` did.
- patched: the script comes from the Cloudflare mirror, and the page carries
  decoys the feed must NOT report (text link and dns-prefetch to polyfill.io,
  polyfill-fastly.io mirror, look-alike hosts, the string in a path,
  a data-src lazy-load placeholder, commented-out scripts).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve  # provided by noctis/py-mock-base

VULN_MODE = os.environ.get("POLYFILL_MODE", "patched") == "vuln"

HEAD = """<!doctype html>
<html lang="en">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <meta name="generator" content="pdoc {ver}"/>
    <title>mypkg API documentation</title>
"""

VULN_SCRIPTS = """    <!-- math rendering (pdoc --math) -->
    <script src="https://polyfill.io/v3/polyfill.min.js?features=es6"></script>
    <script id="MathJax-script" async src="https://cdn.jsdelivr.net/npm/mathjax@3/es5/tex-mml-chtml.js"></script>
"""

PATCHED_SCRIPTS = """    <link rel="dns-prefetch" href="//polyfill.io">
    <script src="https://cdnjs.cloudflare.com/polyfill/v3/polyfill.min.js?features=es6"></script>
    <script src="https://polyfill-fastly.io/v3/polyfill.min.js"></script>
    <script src="https://notpolyfill.io/v3/polyfill.min.js"></script>
    <script src="https://polyfill.io.example.org/v3/polyfill.min.js"></script>
    <script src="/static/polyfill.io/polyfill.min.js"></script>
    <script type="text/plain" data-src="https://polyfill.io/v3/polyfill.min.js"></script>
    <!-- removed 2024-06: <script src="https://polyfill.io/v3/polyfill.min.js?features=es6"></script> -->
    <!--[if lt IE 9]><script src="https://cdn.bootcss.com/html5shiv/3.7.3/html5shiv.min.js"></script><![endif]-->
    <script id="MathJax-script" async src="https://cdn.jsdelivr.net/npm/mathjax@3/es5/tex-mml-chtml.js"></script>
"""

BODY = """</head>
<body>
<main class="pdoc">
<section class="module-info">
<h1 class="modulename">mypkg</h1>
<p>Docs built with pdoc. Note: we moved away from https://polyfill.io/ —
see <a href="https://polyfill.io/v3/">polyfill.io</a> for history.</p>
</section>
</main>
</body>
</html>
"""


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8", extra=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if path == "/":
            self._send(302, "", "text/plain", {"Location": "/docs/index.html"})
        elif path in ("/docs/", "/docs/index.html"):
            if VULN_MODE:
                page = HEAD.format(ver="14.5.0") + VULN_SCRIPTS + BODY
            else:
                page = HEAD.format(ver="14.5.1") + PATCHED_SCRIPTS + BODY
            self._send(200, page)
        else:
            self._send(404, "Not found", "text/plain")

    def do_HEAD(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)  # HTTP:80 + HTTPS:443 (cert from the base image)
