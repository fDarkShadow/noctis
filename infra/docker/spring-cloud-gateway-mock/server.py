#!/usr/bin/env python3
"""Mock VMware Spring Cloud Gateway Actuator — CVE-2022-22947 SpEL injection.

Models the Gateway Actuator route API used by the vulnerability:

    POST   /actuator/gateway/routes/<id>   add a route (JSON body with filters)
    POST   /actuator/gateway/refresh       (re)build routes — triggers evaluation
    GET    /actuator/gateway/routes/<id>   read the applied route back
    DELETE /actuator/gateway/routes/<id>   delete a route

Both modes evaluate plain SpEL arithmetic #{ A * B } on refresh, like the real
Gateway: the 3.1.1 / 3.0.7 fix moved to a SimpleEvaluationContext, which still
does arithmetic (checked on a real 3.1.1, #2470). The difference is type
references: in vuln mode #{ T(java.lang.Math).multiplyExact(A, B) } is
evaluated (StandardEvaluationContext) and the applied route reflects A*B; in
patched mode the refresh fails ("EL1005E: Type cannot be found") and the
previous route cache is kept, so GET /actuator/gateway/routes/<id> 404s. Only
integer multiplication is evaluated — the mock has no code-execution capability.
"""
import json
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN_MODE = os.environ.get("SCG_MODE", "patched") == "vuln"

# Plain SpEL integer multiplication: #{ 12345 * 23456 }. Evaluated by BOTH
# vulnerable and fixed Gateways (the 3.1.1 / 3.0.7 fix swaps
# StandardEvaluationContext for a SimpleEvaluationContext, which still does
# arithmetic) — so it is NOT a vulnerability proof (#2470).
ARITH_RE = re.compile(r"#\{\s*(\d+)\s*\*\s*(\d+)\s*\}")

# Type reference + static method call:
#   #{ T(java.lang.Math).multiplyExact(12345, 23456) }
# Only StandardEvaluationContext (vulnerable) resolves T(...); a fixed Gateway
# throws "EL1005E: Type cannot be found 'java.lang.Math'" during refresh.
TYPEREF_RE = re.compile(
    r"#\{\s*T\(\s*java\.lang\.Math\s*\)\.multiplyExact\(\s*(\d+)\s*,\s*(\d+)\s*\)\s*\}")

# Route definitions as POSTed, and the applied route cache that a refresh
# builds from them (what GET /actuator/gateway/routes/<id> reads).
ROUTES = {}
APPLIED = {}


class RefreshError(Exception):
    pass


def _java_int_mul(a, b):
    """Multiply like SpEL does with int literals: Java 32-bit int, wrapping on
    overflow (87654 * 91234 -> -592909556 on a real Gateway). Keeps CI honest
    about operands whose product does not fit in an int (#2462)."""
    p = (a * b) & 0xFFFFFFFF
    return p - (1 << 32) if p >= (1 << 31) else p


def _eval_value(val):
    """Evaluate a filter value the way the Gateway does on refresh."""
    if not isinstance(val, str) or not (val.strip().startswith("#{") and val.endswith("}")):
        return val
    m = TYPEREF_RE.search(val)
    if m:
        if not VULN_MODE:
            raise RefreshError("EL1005E: Type cannot be found 'java.lang.Math'")
        p = int(m.group(1)) * int(m.group(2))
        if p >= (1 << 31):
            raise RefreshError("ArithmeticException: integer overflow")
        return str(p)
    m = ARITH_RE.search(val)
    if m:
        # Both modes: SimpleEvaluationContext still evaluates arithmetic.
        return str(_java_int_mul(int(m.group(1)), int(m.group(2))))
    if "T(" in val:
        if not VULN_MODE:
            raise RefreshError("EL1005E: Type cannot be found")
    return val


def _apply_filters(route):
    applied = json.loads(json.dumps(route))
    for flt in applied.get("filters", []):
        args = flt.get("args", {}) if isinstance(flt, dict) else {}
        if "value" in args:
            args["value"] = _eval_value(args["value"])
    return applied


def _refresh():
    """Rebuild every route. Like CachingRouteLocator, one failing route makes
    the whole refresh fail and the previous cache is kept (logged as
    "Refresh routes error !!!"; the HTTP reply is still 200)."""
    global APPLIED
    try:
        APPLIED = {rid: _apply_filters(r) for rid, r in ROUTES.items()}
    except RefreshError:
        pass


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json"):
        if not isinstance(body, (bytes, bytearray)):
            if not isinstance(body, str):
                body = json.dumps(body)
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _route_id(self, path):
        # /actuator/gateway/routes/<id>
        prefix = "/actuator/gateway/routes/"
        if path.startswith(prefix):
            rid = path[len(prefix):].strip("/")
            return rid or None
        return None

    def do_POST(self):
        path = self.path.split("?", 1)[0]
        length = int(self.headers.get("Content-Length", 0) or 0)
        raw = self.rfile.read(length) if length else b""

        if path == "/actuator/gateway/refresh":
            _refresh()
            self._send(200, "")
            return

        rid = self._route_id(path)
        if rid is not None:
            try:
                route = json.loads(raw or b"{}")
            except Exception:
                route = {}
            route.setdefault("id", rid)
            # Store the raw definition; evaluation happens on refresh.
            ROUTES[rid] = route
            self._send(201, "")
            return

        self._send(404, {"status": 404, "error": "Not Found"})

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if path == "/actuator/gateway/routes":
            self._send(200, list(APPLIED.values()))
            return
        rid = self._route_id(path)
        if rid is not None:
            route = APPLIED.get(rid)
            if route is None:
                self._send(404, {"status": 404, "error": "Not Found"})
                return
            self._send(200, route)
            return
        if path == "/":
            self._send(200, "Spring Cloud Gateway", "text/plain")
            return
        self._send(404, {"status": 404, "error": "Not Found"})

    def do_DELETE(self):
        path = self.path.split("?", 1)[0]
        rid = self._route_id(path)
        if rid is not None:
            ROUTES.pop(rid, None)
            self._send(200, "")
            return
        self._send(404, {"status": 404, "error": "Not Found"})


if __name__ == "__main__":
    serve(Handler, HTTPServer)
