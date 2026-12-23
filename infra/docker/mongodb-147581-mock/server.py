#!/usr/bin/env python3
"""MongoDB wire-protocol mock for CVE-2026-147581.

M147581_MODE: vuln | patched | vuln_auth_required (command refused: unauthorized) | echo (not MongoDB).
"""
import os
import socketserver
import struct

def element(name, value):
    key = name.encode() + b"\x00"
    if isinstance(value, bool):
        return b"\x08" + key + (b"\x01" if value else b"\x00")
    if isinstance(value, int):
        return b"\x10" + key + struct.pack("<i", value)
    if isinstance(value, float):
        return b"\x01" + key + struct.pack("<d", value)
    data = value.encode() + b"\x00"
    return b"\x02" + key + struct.pack("<i", len(data)) + data


def document(pairs):
    body = b"".join(element(k, v) for k, v in pairs)
    return struct.pack("<i", len(body) + 5) + body + b"\x00"


def op_msg(response_to, pairs):
    body = struct.pack("<I", 0) + b"\x00" + document(pairs)
    return struct.pack("<iiii", 16 + len(body), 7, response_to, 2013) + body


def command_of(message):
    """Name of the first element of the OP_MSG body document."""
    at = 16 + 4 + 1 + 4 + 1
    return message[at:message.index(b"\x00", at)].decode("ascii", "replace")

MODE = os.environ.get("M147581_MODE", "patched")
MODE_ECHO = MODE == "echo"


def reply(command):
    if command == "waitForFailPoint" and MODE == "vuln":
        return [("ok", 0.0), ("errmsg", "noctisNoSuchFailPoint not found"), ("code", 266), ("codeName", "FailPointSetFailed")]
    if command == "waitForFailPoint" and MODE == "vuln_auth_required":
        return [("ok", 0.0), ("errmsg", "command waitForFailPoint requires authentication"), ("code", 13), ("codeName", "Unauthorized")]
    return [("ok", 0.0), ("errmsg", "no such command: '%s'" % command), ("code", 59), ("codeName", "CommandNotFound")]


class Handler(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(10)
        data = b""
        try:
            while True:
                chunk = self.request.recv(4096)
                if not chunk:
                    return
                data += chunk
                while len(data) >= 16 and len(data) >= struct.unpack("<i", data[:4])[0] >= 16:
                    size, request_id, _, opcode = struct.unpack("<iiii", data[:16])
                    message, data = data[:size], data[size:]
                    if opcode != 2013:
                        return
                    if MODE_ECHO:
                        self.request.sendall(message)
                    else:
                        self.request.sendall(op_msg(request_id, reply(command_of(message))))
        except (OSError, ValueError, struct.error):
            return


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


if __name__ == "__main__":
    Server(("0.0.0.0", 27017), Handler).serve_forever()
