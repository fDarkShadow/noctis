#!/usr/bin/env python3
"""WordPress ProPlayer playlist-controller.php pp_playlist_id SQL injection mock.

PROPLAYER_MODE:
  vuln       pp_playlist_id goes into a 3-column SELECT inside a quoted, parenthesised string; the third column is printed
  patched    pp_playlist_id cast to int
  reflector  non-ProPlayer page that echoes the raw query string (payload, not its result)
PROPLAYER_DIR  WordPress folder, default "" (web root).
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit
from mocklib import serve

MODE = os.environ.get("PROPLAYER_MODE", "patched")
DIR = os.environ.get("PROPLAYER_DIR", "")


def split_top(s):
    out, depth, cur = [], 0, ""
    for ch in s:
        depth += (ch == "(") - (ch == ")")
        if ch == "," and depth == 0:
            out.append(cur)
            cur = ""
        else:
            cur += ch
    out.append(cur)
    return [c.strip() for c in out]


def eval_col(c):
    if re.fullmatch(r"-?\d+", c):
        return c
    if c.lower() == "null":
        return ""
    m = re.fullmatch(r"(?i)concat\((.*)\)", c)
    if not m:
        raise ValueError(c)
    res = ""
    for part in split_top(m.group(1)):
        if re.fullmatch(r"(?i)0x[0-9a-f]+", part) and len(part) % 2 == 0:
            res += bytes.fromhex(part[2:]).decode("latin-1")
        elif re.fullmatch(r"\d+\*\d+", part):
            a, b = part.split("*")
            res += str(int(a) * int(b))
        else:
            raise ValueError(part)
    return res


def run_query(v):
    """SELECT id, name, x FROM playlists WHERE id=('<v>')"""
    v = v.strip()
    if re.fullmatch(r"-?\d+", v):
        return [("1", "x", "Playlist")] if v == "1" else []
    m = re.fullmatch(r"(?is)(-?\d+)'\)\s+union\s+all\s+select\s+(.+?)\s*(?:--(?:\s.*)?|#.*)?", v)
    if not m:
        raise ValueError(v)
    cols = split_top(m.group(2))
    if len(cols) != 3:
        raise ValueError("columns")
    return [tuple(eval_col(c) for c in cols)]


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode("latin-1", "replace")
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parts = urlsplit(self.path)
        params = dict(parse_qsl(parts.query, keep_blank_values=True))
        if parts.path not in (DIR + "/wp-content/plugins/proplayer/playlist-controller.php",):
            self._send(404, "<html><body><h1>404 Not Found</h1></body></html>")
            return
        if MODE == "reflector":
            self._send(200, "<html><body><p>Your request: " + parts.query + "</p></body></html>")
            return
        value = params.get("pp_playlist_id", "")
        if MODE != "vuln":
            m = re.match(r"\s*-?\d+", value)
            value = str(int(m.group(0))) if m else "0"
        try:
            rows = run_query(value)
        except ValueError:
            rows = []
        body = "<?xml version=\"1.0\"?><playlist>" + "".join("<track><title>%s</title></track>" % r[2] for r in rows) + "</playlist>"
        self._send(200, body)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
