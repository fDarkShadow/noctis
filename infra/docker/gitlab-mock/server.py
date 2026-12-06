#!/usr/bin/env python3
"""GitLab CE mock for CVE-2021-22205 (ExifTool DjVu annotation RCE via Workhorse).

GET  /users/sign_in  — sign-in page with the versioned application CSS hash and the
                       csrf-token <meta>, like GitLab 13.x.
POST /uploads/user   — Workhorse runs ExifTool on every uploaded file named *.jpg /
                       *.jpeg / *.tiff before Rails sees the request (no auth). Vulnerable
                       releases (< 13.8.8 / 13.9.6 / 13.10.3) hand ExifTool a DjVu file
                       renamed .jpg, whose ANTa chunk "(metadata (Copyright ...qx{cmd}...))"
                       is eval'd by Perl: the vuln mode runs the curl/wget callback found in a
                       well-formed DjVu ANTa chunk. Fixed releases only pass real JPEG/TIFF
                       content to ExifTool: the patched mode never calls back. Both answer
                       422 (no logged-in user), as the real Rails controller does.

GITLAB_MODE=fixed_shared_hash: a fixed 13.10.3 — no callback, but the same CSS hash
as the vulnerable 13.10.x it patches; only gon.revision (sent with Accept: text/html,
like real GitLab) tells it apart.
"""
import os
import re
import struct
import threading
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("GITLAB_MODE", "vuln")
VULN_MODE = MODE == "vuln"

# A CSS hash from the feed's vulnerable list (real 13.10.1 and 13.10.3 both serve 02aa95…)
VULN_HASH = "015d088713b23c749d8be0118caeb21039491d9812c75c913f48d53559ab09df"
# A hash that is NOT in the vulnerable list (patched release)
PATCHED_HASH = "00000000000000000000000000000000000000000000000000000000deadbeef"

# gon.revision = release commit: 13.10.1 (vuln), 13.10.3 (fixed, same CSS), 13.11.0
REVISION = {"vuln": "c93927607f5", "fixed_shared_hash": "b1774ad36a9"}.get(MODE, "fe69f9a3841")

CSRF_TOKEN = "mOckCsrfT0ken+noctis/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=="


def _sign_in_html(css_hash, html_accept):
    gon = f'gon.revision="{REVISION}";gon.gitlab_url="http://localhost";' if html_accept else ""
    return f"""<!DOCTYPE html>
<html class="devise-layout-html">
<head>
  <meta charset="utf-8">
  <title>Sign in · GitLab</title>
  <link rel="stylesheet" media="all" href="/assets/application-{css_hash}.css" />
  <meta name="csrf-param" content="authenticity_token" />
  <meta name="csrf-token" content="{CSRF_TOKEN}" />
  <script>
//<![CDATA[
window.gon={{}};{gon}
//]]>
</script>
</head>
<body class="ui-indigo login-page application navless">
  <div class="login-page">
    <h1>GitLab Community Edition</h1>
    <form class="new_user gl-show-field-errors" action="/users/sign_in" method="post">
      <input type="text" name="user[login]" />
      <input type="password" name="user[password]" />
      <button type="submit">Sign in</button>
    </form>
  </div>
</body>
</html>""".encode()


REJECTED_422 = (b"<!DOCTYPE html>\n<html>\n<head>\n  <title>The change you requested was rejected (422)</title>\n"
                b"</head>\n<body>\n  <h1>The change you requested was rejected.</h1>\n</body>\n</html>\n")


def _djvu_annotation(data):
    """Return the ANTa chunk text of a well-formed DjVu file, else None."""
    if not data.startswith(b"AT&TFORM") or len(data) < 16:
        return None
    form_len = struct.unpack(">I", data[8:12])[0]
    if data[12:16] != b"DJVU" or form_len + 12 > len(data):
        return None
    off, end = 16, 12 + form_len
    while off + 8 <= end:
        cid = data[off:off + 4]
        clen = struct.unpack(">I", data[off + 4:off + 8])[0]
        chunk = data[off + 8:off + 8 + clen]
        if len(chunk) != clen:
            return None
        if cid == b"ANTa":
            return chunk.decode("latin-1")
        off += 8 + clen + (clen & 1)
    return None


def _uploaded_files(body, content_type):
    m = re.search(r'boundary="?([^";]+)"?', content_type or "")
    if not m:
        return []
    files = []
    for part in body.split(b"--" + m.group(1).encode())[1:]:
        head, _, content = part.partition(b"\r\n\r\n")
        fn = re.search(rb'filename="([^"]*)"', head)
        if fn:
            files.append((fn.group(1).decode("latin-1"), content[:-2] if content.endswith(b"\r\n") else content))
    return files


def _callback(url):
    try:
        urllib.request.urlopen(url, timeout=5).read()
    except Exception:
        pass


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def _send(self, code, body, content_type="text/html; charset=utf-8", extra=None):
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        for k, v in (extra or []):
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?")[0]
        if path == "/users/sign_in":
            css_hash = VULN_HASH if MODE in ("vuln", "fixed_shared_hash") else PATCHED_HASH
            html_accept = "text/html" in (self.headers.get("Accept") or "")
            self._send(200, _sign_in_html(css_hash, html_accept),
                       extra=[("Set-Cookie", "_gitlab_session=0123456789abcdef0123456789abcdef; path=/; HttpOnly")])
        else:
            self._send(404, b"Not Found", content_type="text/plain")

    def do_POST(self):
        path = self.path.split("?")[0]
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length) if length else b""
        if path.startswith("/uploads/"):
            for name, content in _uploaded_files(body, self.headers.get("Content-Type")):
                if not re.search(r"\.(jpe?g|tiff?)$", name, re.I):
                    continue
                ant = _djvu_annotation(content)
                if VULN_MODE and ant and "(metadata" in ant and "qx{" in ant:
                    cmd = re.search(r"qx\{([^}]*)\}", ant)
                    url = re.search(r"(https?://[^\s|;'\"]+)", cmd.group(1)) if cmd else None
                    if url:
                        threading.Thread(target=_callback, args=(url.group(1),), daemon=True).start()
            self._send(422, REJECTED_422)
        else:
            self._send(302, b"", content_type="text/plain", extra=[("Location", "/users/sign_in")])


if __name__ == "__main__":
    serve(Handler, HTTPServer)
