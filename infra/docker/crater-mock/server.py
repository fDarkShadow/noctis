#!/usr/bin/env python3
"""Crater Invoice mock (CVE-2024-55556). Cookies were captured from craterapp/crater:testing.

CRATER_MODE: vuln (cookie driver, APP_KEY of .env.example), patched (own APP_KEY), installer (not installed yet,
vulnerable), filedriver (public key, server side sessions), nobanner (same cookies, not a Crater page)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("CRATER_MODE", "patched")
PUBLIC = [
    "XSRF-TOKEN=eyJpdiI6IkxlemVWWTdNM1IwaXBtOHJaTHpURWc9PSIsInZhbHVlIjoiVVBzSVY5OHRJMm5yOVEzOWl0UEJiNUsyaWNhOHp0SGhZM0FsVmlkRmNHM0VGYVE2RVpHQk5sbXdQL3Z3QVVJYWdoTzA2djB4WmtJOGlHWFZUdXg5RkE5UWQrdi9wVHRMNkZSaGgrZURwNWVyQVRBdXdZZDZGdnhzYjJQUGNXSW8iLCJtYWMiOiI1NjIzNmY3OGQ1NzBlNjUyMDBiMTUxMjI0OWJjMjU3Nzc1YTY2OGYwNTk1OTA2YTY0OWQ0ODI4NTc0ZGFhMGI3IiwidGFnIjoiIn0%3D",
    "laravel_session=eyJpdiI6IjB1VHhneDN6K29DNjF5K2lySFQ5OUE9PSIsInZhbHVlIjoicHdBSlphZmhpdlRoNURaZERzOHo1eitmZEh5UUNtVDNaV1QwNFJuajd5N0h2SHU3R0NsNktnajRzUVFxcEdDT1IvemlPaEY3OHZYMFVGRXJXZmF5azhJVml6NGJVNVZiYm1ybWZFbGRaNmh2ckdVaVdhV1k5NW0vQ0ViZUVMTTAiLCJtYWMiOiI5MGYzY2ViNTU1MDlmZjdhODE5NzAwZGUxYjU5NWQwMDU1MjhmZTk0MjBmN2E5OGIxNWRiMWFhMzAwZGU5OWEzIiwidGFnIjoiIn0%3D",
    "qiuNJEZVZGFOFaH2suBgro0xdNki3CNcupUKu7XW=eyJpdiI6IksvSmRiSGRNWGZza1JTdWxVT0xtclE9PSIsInZhbHVlIjoiYmNSU0JueW5VZ1RyNUZwSzdLMy9MSG91NTlnWVdOWjRPV1FtQll2YlFyRmdEdzhhUWxoWm95ZW5XTS9RU09tZWxBZjNsN0Z3S0syU3FodXdjdzdjL0owQzlIV3NPU1VaWm42N1dLeXJqUFRZbWdFSGplcHpoS2xNYU1qNFFZdjJ5c2hvUmN2N09wMmRBa2FTZGphVi9EMmI5aVVteGRCM1BNVldUejRJNFdCcVVBOEljQVBNZHpqR3dSaFBNWGNaVGJnSk9iaVlnZGgxczdwVkdVaFArYytpbU9LY2ROSkd2NUQ1ZCs1RnJvT3I5Mmx0RXpLSy9LRXM2SWFWNU5vOWpudGdZT0t6akVldzNkWkdZblhJUHZ1TmhhQ083YVBjbXVvMjVyeGswNlorVWMrOEJUd2paVGN1NWZ5Z25RS08wdHN4YktKWDd1ZG10MEhQdTNqOEp4dGQ0NUN0eVdGR2lrVjN6VXhoalBNPSIsIm1hYyI6Ijc4ZWMzZTRkYTE2MWRiMjc3MTZkZjJjMzkzODYwNmYxYTJiZmU3NjAwMWQ1Mjg0ZmQ2M2NlYjNmZDI5N2Q1ODIiLCJ0YWciOiIifQ%3D%3D",
]
OWN = [
    "XSRF-TOKEN=eyJpdiI6IlRaMURzOHNlaXNiUkwvTTR2RHRHMUE9PSIsInZhbHVlIjoic2dLM3FKV0pha2t3aVUrbVdqSjFhYkg3djd2Yjg2b1p3aE1IMGdRQlgyR1J2czdwU3NpNjg1RFRoQTNGRzNwRGkveVFhNDZsckpTTGVaSVk4Rkd3UURKa0t4S0dYdXVUUFZHUnAxR0YwYVBsd1EyK0NYL20xdXdpV1ZDbGk4b1EiLCJtYWMiOiIwMDg5MDY5OWU5NjFiMTQ2YWJjOTM1N2MwNGQwYjRlOTQyOWY5NzY0ZjIzMzE4NmI1MGEwM2M5ODk4NDRjNzEwIiwidGFnIjoiIn0%3D",
    "laravel_session=eyJpdiI6InUyY2dSSGZYemd6MnluOEFKbkdsSmc9PSIsInZhbHVlIjoiRnZKR1p1WFFmWTAzQkNsL3YwZGRhMnVEM1VGRnBJVzlObjRiVnhwVTB1RkJDc3lab1ZzR2xpUC8vQjJwWUVqaEZmd1V5UkVFbUt4bE9SU1dFdDAwSnFDK0MybnlGbFREb0ZrMDRFV09jS1duTmwwZmUzYlc4aFh1ZC9rdnlkUzEiLCJtYWMiOiJkNDIzYzI5NTk1MzYzZjU5YmQ0YmZkMmQ5NGQwYTJiMTg1ODJiZDU4NzdlYjdjYmNjZjE5N2U3OGM4YzY4YjYyIiwidGFnIjoiIn0%3D",
    "W9ZfuBuFdraiT91SnxPpFLVOWICHp5Ch7fDVIgpf=eyJpdiI6IjkyWGtxSWdkNURKYmtZdjE2dVQ1c3c9PSIsInZhbHVlIjoicHd0NTZkWjc3V3lyeVVNanhDdnZ0YnJsUnVZMElWVzRmYmNYNEZnQ2Eyd09SbEZFUHFUYkZIYXYxUkRKUkNIWXFvY2hxMW9RQ2E4V2hIRTNZRG0xY2pWVFdsWllkendTWjRJMUtMNi92Q1dtU0p5VG1YcmhZUEdWRmVFeWdDc0dVeUhHbmNkcWZvampzY2FqNmhjSGFQckRkakg5K0gxT3NjL09FZWhXNGRYTnc5K0Z3bENGejU5QzZHWU5abnJvY2ZyTElnSmJoclhacllZRk9ZU2I3N1ZyNk9tQjdZZUtGUjVnaWh3MTNoTkdEMVNzMklYZFhrRUlJTDFLY0NZeWpVRUYxc0RTb1BvS0VJcDVpSjRLc3UzbUxBaGVVSHZoOWZneXpmM0lhS2Y2TEJqbC95aUI1ZDNrMUN4RDRSRXpQSzlGOWZWazhlNkhsRjI4RWE3MndtMFM4Rmp1WXlRcDN0d1QrQ2VPcHFrPSIsIm1hYyI6IjRmZjY1NWYzNzRiZjE1ZjBmYTY2Nzk4NzcwMThhOTNkMTgyNTdlNzQzZjFkNzFiMDExMzU0MjVkNGE1MzkwNTQiLCJ0YWciOiIifQ%3D%3D",
]


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, code, body, headers=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=UTF-8")
        self.send_header("Content-Length", str(len(body)))
        for k, v in headers:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        cookies = OWN if MODE == "patched" else PUBLIC
        if MODE == "filedriver":
            cookies = cookies[:2]
        sent = [("Set-Cookie", c + "; path=/; httponly") for c in cookies]
        app = "<html><head><title>Invoices</title></head><body><script>window.Crater.start()</script></body></html>"
        if MODE == "nobanner":
            app = "<html><head><title>Other</title></head><body></body></html>"
        if self.path == "/login":
            if MODE == "installer":
                return self._send(302, "Redirecting", sent + [("Location", "http://crater.test/installation")])
            return self._send(200, app, sent)
        if self.path == "/installation":
            return self._send(200, app)
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
