#!/usr/bin/env python3
"""Wazuh manager authd (TCP 1515, TLS) enrollment answers, as observed on wazuh-manager 4.13.1 / 4.14.5 / 4.14.6.

Modes (WAZUH_MODE): vuln, legacy (vulnerable 4.0 - 4.12 reply format), patched (rejects the dot names), password (enrollment password required),
other (an unrelated TLS service). The mock never enrolls anything.
"""
import os
import re
import socketserver
import ssl

MODE = os.environ.get("WAZUH_MODE", "patched")


def reply(line):
    if MODE == "other":
        return "HTTP/1.1 400 Bad Request\r\n\r\n"
    if MODE == "password" and not line.startswith("OSSEC PASS: "):
        return "ERROR: Invalid password. Unable to add agent"
    name = re.search(r"A:'([^']*)'", line)
    if not name:
        return "ERROR: Invalid request for new agent. Unable to add agent"
    name = name.group(1)
    bad = not re.fullmatch(r"[A-Za-z0-9._-]{2,128}", name) or (MODE == "patched" and name in (".", ".."))
    if bad:
        return "ERROR: Invalid agent name: %s. Unable to add agent" % name
    ip = re.search(r" IP:'([^']*)'", line)
    if ip and not re.fullmatch(r"(\d{1,3}\.){3}\d{1,3}|any|src", ip.group(1)):
        return "ERROR: Invalid IP: %s. Unable to add agent" % ip.group(1)
    group = re.search(r" G:'([^']*)'", line)
    if group:
        return "ERROR: Invalid group: %s. Unable to add agent" % group.group(1)
    return "ERROR: Duplicate agent name: %s. Unable to add agent" % name


class Handler(socketserver.BaseRequestHandler):
    def handle(self):
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain("/certs/server.crt", "/certs/server.key")
        try:
            with ctx.wrap_socket(self.request, server_side=True) as sock:
                sock.settimeout(10)
                data = b""
                while not data.endswith(b"\n"):
                    chunk = sock.recv(4096)
                    if not chunk:
                        return
                    data += chunk
                answer = reply(data.decode("utf-8", "replace").strip())
                if MODE == "legacy":
                    sock.sendall(answer.replace(". Unable to add agent", "").encode())
                    sock.sendall(b"ERROR: Unable to add agent")
                else:
                    sock.sendall(answer.encode())
        except (OSError, ssl.SSLError):
            pass


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


if __name__ == "__main__":
    Server(("0.0.0.0", int(os.environ.get("PORT", "1515"))), Handler).serve_forever()
