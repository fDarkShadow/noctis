#!/usr/bin/env python3
"""Raw-TCP DICOM storage receiver (port 11112) for CVE-2026-144471. Modes (DCM_MODE): vuln (storescp 5.35.2),
patched (rejects the UID), aet (vulnerable, accepts only the called AE title STORESCP), other (another DICOM product; its C-STORE reply mimics the vulnerable one)."""
import os
import socket
import struct
import threading

MODE = os.environ.get("DCM_MODE", "patched")
VERSION = b"OTHERSCP_1.0" if MODE == "other" else b"dcm4che-5.35.2"
if MODE == "patched":
    COMMENT = b"java.lang.IllegalArgumentException: Invalid Affected SOP Instanc"
else:
    COMMENT = b"java.nio.file.FileSystemException: /var/local/dcm4che/storescp/./"


def item(kind, data):
    return bytes([kind, 0]) + struct.pack(">H", len(data)) + data


def pdu(kind, data):
    return bytes([kind, 0]) + struct.pack(">I", len(data)) + data


def element(group, elem, value):
    return struct.pack("<HHI", group, elem, len(value)) + value


def read_pdu(conn):
    head = b""
    while len(head) < 6:
        chunk = conn.recv(6 - len(head))
        if not chunk:
            return None, b""
        head += chunk
    size = struct.unpack(">I", head[2:])[0]
    body = b""
    while len(body) < min(size, 65536):
        chunk = conn.recv(min(size, 65536) - len(body))
        if not chunk:
            break
        body += chunk
    return head[0], body


def handle(conn):
    try:
        conn.settimeout(10)
        kind, body = read_pdu(conn)
        if kind != 1:
            return
        if MODE == "aet" and body[4:20].strip() != b"STORESCP":
            conn.sendall(pdu(3, b"\x00\x01\x01\x07"))
            return
        accept = item(0x21, b"\x01\x00\x00\x00" + item(0x40, b"1.2.840.10008.1.2"))
        user = item(0x50, item(0x51, struct.pack(">I", 16384)) + item(0x52, b"1.2.40.0.13.1.3") + item(0x55, VERSION))
        conn.sendall(pdu(2, body[:68] + item(0x10, b"1.2.840.10008.3.1.1.1") + accept + user))
        kind, body = read_pdu(conn)
        if kind != 4:
            return
        read_pdu(conn)  # the data set
        command = (element(0, 0x100, b"\x01\x80") + element(0, 0x120, b"\x01\x00") + element(0, 0x800, b"\x01\x01")
                   + element(0, 0x900, b"\x10\x01") + element(0, 0x902, COMMENT))
        command = element(0, 0, struct.pack("<I", len(command))) + command
        conn.sendall(pdu(4, struct.pack(">I", len(command) + 2) + b"\x01\x03" + command))
        conn.recv(64)
    except OSError:
        pass
    finally:
        conn.close()


def main():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("0.0.0.0", int(os.environ.get("DCM_PORT", "11112"))))
    s.listen(16)
    while True:
        conn, _ = s.accept()
        threading.Thread(target=handle, args=(conn,), daemon=True).start()


if __name__ == "__main__":
    main()
