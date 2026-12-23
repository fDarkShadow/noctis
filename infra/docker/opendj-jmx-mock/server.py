#!/usr/bin/env python3
"""OpenDJ JMX connection handler (RMI registry + RMI server on one TCP port).

The replies are the bytes real OpenDJ 5.1.0 and 5.1.1 servers sent: the registry lookup of the OpenDJ connector (the
port of the stub is patched) and the answer to RMIServer.newClient(Integer): 5.1.0 deserializes the object and fails
with a ClassCastException, 5.1.1 rejects it in the credentials filter.

OPENDJ_MODE: vuln, patched, other (a registry that has no OpenDJ connector).
"""
import os
import socket
import threading

MODE = os.environ.get("OPENDJ_MODE", "patched")
HERE = os.path.dirname(os.path.abspath(__file__))
ACK = bytes.fromhex("4e0009") + b"127.0.0.1" + bytes.fromhex("000096a6")
HASH_NEW_CLIENT = bytes.fromhex("f0e074eaad0caea8")
NAME = b"org.opends.server.protocols.jmx.client-unknown"


def load(name):
    with open(os.path.join(HERE, name)) as f:
        return bytes.fromhex(f.read().strip())


def lookup_reply():
    reply = load("lookup.hex")
    # UnicastRef: u16 host length, host, u32 port. Port 1 is never reachable, like a port hidden behind NAT.
    host = reply.index(b"127.0.0.1", reply.index(b"UnicastRef"))
    at = host + len(b"127.0.0.1")
    return reply[:at] + (1).to_bytes(4, "big") + reply[at + 4:]


def handle(c):
    try:
        c.settimeout(5)
        data = c.recv(2048)
        if not data.startswith(b"JRMI\x00\x02K"):
            return
        c.sendall(ACK)
        call = c.recv(4096)
        if b"P\xac\xed\x00\x05" not in call:
            return
        if NAME in call:
            if MODE == "other":
                c.sendall(bytes.fromhex("51aced0005770f02") + b"java.rmi.NotBoundException")
            else:
                c.sendall(lookup_reply())
        elif HASH_NEW_CLIENT in call and MODE != "other":
            c.sendall(load("newclient-vuln.hex" if MODE == "vuln" else "newclient-patched.hex"))
    except OSError:
        pass
    finally:
        c.close()


def main():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("0.0.0.0", int(os.environ.get("OPENDJ_PORT", "1689"))))
    s.listen(16)
    while True:
        c, _ = s.accept()
        threading.Thread(target=handle, args=(c,), daemon=True).start()


if __name__ == "__main__":
    main()
