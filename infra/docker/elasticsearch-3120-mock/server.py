#!/usr/bin/env python3
"""Elasticsearch mock for CVE-2014-3120 (dynamic MVEL scripting RCE, ES < 1.2).

vuln:    an ES 1.1.1 node with dynamic scripting on. A _search (POST body, or
         GET ?source=) whose script_fields carry an MVEL script is "run": the
         mock honours exactly one benign expression,
             new java.lang.StringBuilder("<token>").reverse().toString()
         and returns the reversed token in the hit's fields, as a real node
         does. Any other script is refused, so the mock never runs code.
         ES_EMPTY=1: the index holds no document — every shard succeeds, the
         script is accepted but has no hit to run on (hits.total 0).
         ES_EMPTY=noindex: no index at all — zero shards, nothing to prove.
         ES_LINE=0.90: a 0.90.13 node, which returns single-valued fields as
         scalars ("f":"v") instead of 1.x arrays ("f":["v"]).
patched: dynamic scripting disabled (ES >= 1.2 default) -> every shard fails
         at parse time with "dynamic scripting for [mvel] disabled", 400.

Serves HTTP:80 and HTTPS:443 (self-signed cert from the base image).
"""
import json
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN_MODE = os.environ.get("ES_MODE", "patched") == "vuln"
EMPTY_MODE = os.environ.get("ES_EMPTY", "0")
EMPTY = EMPTY_MODE == "1"
NOINDEX = EMPTY_MODE == "noindex"
LINE_090 = os.environ.get("ES_LINE", "") == "0.90"

BANNER = json.dumps({
    "status": 200,
    "name": "noctis-node-1",
    "version": {
        "number": ("0.90.13" if LINE_090 else "1.1.1") if VULN_MODE else "1.2.0",
        "build_hash": "f1585f096d3f3985e73456debdc1a0745f512bbc",
        "build_snapshot": False,
        "lucene_version": "4.7",
    },
    "tagline": "You Know, for Search",
})

DISABLED = json.dumps({
    "error": "SearchPhaseExecutionException[Failed to execute phase [query], "
             "all shards failed; shardFailures {[noctis][noctis][0]: "
             "SearchParseException[[noctis][0]: from[-1],size[1]: Parse Failure "
             "[Failed to parse source]]; nested: ScriptException[dynamic "
             "scripting for [mvel] disabled]; }]",
    "status": 400,
})

SB_RE = re.compile(
    r'^\s*new\s+java\.lang\.StringBuilder\(\s*"([A-Za-z0-9]{1,64})"\s*\)'
    r'\.reverse\(\)\.toString\(\)\s*;?\s*$'
)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json; charset=UTF-8"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _search(self, raw):
        try:
            req = json.loads(raw or "{}")
        except ValueError:
            self._send(400, json.dumps({"error": "SearchParseException[Failed to parse source]", "status": 400}))
            return
        if NOINDEX:
            # No index: no shard parses the source, so nothing is compiled.
            self._send(200, json.dumps({
                "took": 1, "timed_out": False,
                "_shards": {"total": 0, "successful": 0, "failed": 0},
                "hits": {"total": 0, "max_score": 0.0, "hits": []},
            }))
            return
        if not VULN_MODE and req.get("script_fields"):
            # Dynamic scripting disabled: every shard fails to parse the source.
            self._send(400, DISABLED)
            return

        fields = {}
        for name, spec in (req.get("script_fields") or {}).items():
            spec = spec or {}
            if spec.get("lang", "mvel") != "mvel":
                self._send(400, json.dumps({
                    "error": "ElasticsearchIllegalArgumentException[script_lang not supported [%s]]" % spec.get("lang"),
                    "status": 400,
                }))
                return
            m = SB_RE.match(str(spec.get("script", "")))
            if not m:
                self._send(400, json.dumps({
                    "error": "ScriptException[mock only runs the StringBuilder probe]",
                    "status": 400,
                }))
                return
            value = m.group(1)[::-1]
            fields[name] = value if LINE_090 else [value]

        hits = [] if EMPTY else [{
            "_index": "noctis", "_type": "doc", "_id": "1", "_score": 1.0,
            "fields": fields,
        }]
        self._send(200, json.dumps({
            "took": 2,
            "timed_out": False,
            "_shards": {"total": 5, "successful": 5, "failed": 0},
            "hits": {"total": len(hits), "max_score": 1.0 if hits else None, "hits": hits},
        }))

    def do_GET(self):
        url = urlsplit(self.path)
        if url.path == "/":
            self._send(200, BANNER)
        elif url.path.endswith("/_search"):
            self._search(parse_qs(url.query).get("source", ["{}"])[0])
        else:
            self._send(404, json.dumps({"status": 404}))

    def do_POST(self):
        if not urlsplit(self.path).path.endswith("/_search"):
            self._send(404, json.dumps({"status": 404}))
            return
        length = int(self.headers.get("Content-Length", 0) or 0)
        raw = self.rfile.read(length) if length else b""
        self._search(raw.decode("utf-8", "replace"))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
