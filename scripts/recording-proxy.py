"""Recording TCP proxy: listen on one port, forward to the Sentinel service, and keep every byte
devices send (and the size of every answer), per connection, with times.

Usage: python scripts/recording-proxy.py <listen-port> <upstream-port> <log-file>
Runs until killed. The log is JSON lines: {"t": unix time, "conn": n, "dir": "up"|"down", "len": n,
"data": latin-1 text of the bytes sent up (answers are logged by size only)}.
"""
import json
import socket
import sys
import threading
import time

lport, uport, path = int(sys.argv[1]), int(sys.argv[2]), sys.argv[3]
lock = threading.Lock()
log = open(path, "a", encoding="utf-8")
count = [0]


def rec(**kw):
    with lock:
        log.write(json.dumps(kw) + "\n")
        log.flush()


def pipe(src, dst, conn, direction):
    try:
        while True:
            b = src.recv(65536)
            if not b:
                break
            if direction == "up":
                rec(t=time.time(), conn=conn, dir="up", len=len(b), data=b.decode("latin-1"))
            else:
                rec(t=time.time(), conn=conn, dir="down", len=len(b))
            dst.sendall(b)
    except OSError:
        pass
    finally:
        for s in (src, dst):
            try:
                s.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass


srv = socket.socket()
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("127.0.0.1", lport))
srv.listen(64)
print(f"recording proxy on 127.0.0.1:{lport} -> 127.0.0.1:{uport}", flush=True)
while True:
    c, addr = srv.accept()
    count[0] += 1
    n = count[0]
    u = socket.create_connection(("127.0.0.1", uport))
    rec(t=time.time(), conn=n, dir="open", len=0, data=f"{addr[0]}:{addr[1]}")
    threading.Thread(target=pipe, args=(c, u, n, "up"), daemon=True).start()
    threading.Thread(target=pipe, args=(u, c, n, "down"), daemon=True).start()
