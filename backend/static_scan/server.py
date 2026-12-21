"""Local single-job transient channel. The supervisor handles bounded bytes only."""

import json
import os
import signal
import socket
import struct
import subprocess
import sys
import tempfile
from pathlib import Path
from threading import BoundedSemaphore, Thread

PATH = "/run/traceon-static/scan.sock"
CAP = 1024 * 1024
OUTPUT = 65536
TIMEOUT = 7
SLOT = BoundedSemaphore()
PREAMBLE = b"TS11"


def read_exact(sock, size):
    result = bytearray()
    while len(result) < size:
        chunk = sock.recv(size - len(result))
        if not chunk:
            raise ValueError("short_frame")
        result.extend(chunk)
    return bytes(result)


def send(sock, output):
    sock.sendall(struct.pack("!I", len(output)) + output)


def handle(conn):
    try:
        with conn:
            conn.settimeout(1)
            hello = read_exact(conn, 9)
            size = struct.unpack("!I", hello[5:])[0]
            if hello[:4] != PREAMBLE or hello[4] not in (0, 1) or not 1 <= size <= CAP:
                return
            conn.sendall(b"Y")
            raw = read_exact(conn, size)
            with (
                tempfile.TemporaryFile(dir="/tmp") as reply,
                subprocess.Popen(
                    [sys.executable, "-B", "scan.py", str(hello[4])],
                    stdin=subprocess.PIPE,
                    stdout=reply,
                    stderr=subprocess.DEVNULL,
                    start_new_session=True,
                ) as scan,
            ):
                try:
                    scan.communicate(raw, timeout=TIMEOUT)
                    reply.seek(0)
                    output = reply.read(OUTPUT + 1)
                    if scan.returncode != 0 or not 1 <= len(output) <= OUTPUT:
                        output = b'{"status":"failed"}'
                except subprocess.TimeoutExpired:
                    os.killpg(scan.pid, signal.SIGKILL)
                    scan.communicate()
                    output = b'{"status":"time_limit"}'
            send(conn, output)
    except (OSError, ValueError):
        return
    finally:
        SLOT.release()


def query(raw, ocr):
    with socket.socket(socket.AF_UNIX) as sock:
        sock.settimeout(9)
        sock.connect(PATH)
        sock.sendall(PREAMBLE + bytes([ocr]) + struct.pack("!I", len(raw)))
        state = read_exact(sock, 1)
        if state != b"Y":
            return b'{"status":"busy"}'
        sock.sendall(raw)
        size = struct.unpack("!I", read_exact(sock, 4))[0]
        if not 1 <= size <= OUTPUT:
            raise ValueError("response_limit")
        return read_exact(sock, size)


def serve():
    Path(PATH).unlink(missing_ok=True)
    with socket.socket(socket.AF_UNIX) as listener:
        listener.bind(PATH)
        os.chmod(PATH, 0o660)
        listener.listen(2)
        while True:
            conn, _ = listener.accept()
            if SLOT.acquire(blocking=False):
                Thread(target=handle, args=(conn,), daemon=True).start()
            else:
                with conn:
                    conn.settimeout(0.2)
                    try:
                        read_exact(conn, 9)
                        conn.sendall(b"B")
                    except (OSError, ValueError):
                        pass


if __name__ == "__main__":
    if len(sys.argv) > 1:
        raw = sys.stdin.buffer.read(CAP + 1)
        if not 1 <= len(raw) <= CAP:
            print(json.dumps({"status": "size_limit"}))
        else:
            sys.stdout.buffer.write(query(raw, "--ocr" in sys.argv))
    else:
        serve()
