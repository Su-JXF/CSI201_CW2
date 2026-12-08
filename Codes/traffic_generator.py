#!/usr/bin/env python3
"""
traffic_generator.py - Task 3: traffic generation.

Runs on a Mininet host. From the Mininet CLI (Mininet replaces host names
such as h7 with their IP address):

  h7 python3 traffic_generator.py server --port 5001 &
  h1 python3 traffic_generator.py icmp  --dst h5 --rate 5   --duration 10
  h3 python3 traffic_generator.py tcp   --dst h7 --port 5001 --rate 20  --duration 10
  h8 python3 traffic_generator.py flood --dst h7 --port 5001 --rate 2   --duration 10   (low rate)
  h8 python3 traffic_generator.py flood --dst h7 --port 5001 --rate 100 --duration 10   (high rate)

Modes
  server : TCP service for the Enterprise Server h7 (accepts connections, reads data).
  icmp   : ICMP echo requests (ping) at --rate packets/s for --duration s.
  tcp    : normal TCP traffic - ONE connection that sends a --size byte
           message --rate times per second for --duration s.
  flood  : controlled high-rate TCP traffic for the security experiment -
           --rate NEW connection attempts per second, each from a new source
           port, i.e. each attempt is a distinct TCP five-tuple.

Every client mode ends by printing one line "RESULT {json}" with the start
time, end time and counters of the run. experiment.py reads this line.
The bottom of the file has helper functions experiment.py uses to start
these modes on Mininet hosts.
"""

import argparse
import json
import os
import re
import socket
import subprocess
import sys
import threading
import time

SCRIPT = os.path.abspath(__file__)


def report(result):
    print("RESULT " + json.dumps(result), flush=True)
    return result


# --------------------------------------------------------------------------
# server (runs on h7)
# --------------------------------------------------------------------------
def run_server(port):
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind(("0.0.0.0", port))
    server.listen(512)
    print("TCP server listening on port %d" % port, flush=True)
    while True:
        conn, _addr = server.accept()
        threading.Thread(target=_drain, args=(conn,), daemon=True).start()


def _drain(conn):
    """Read everything the client sends until it closes the connection."""
    try:
        while conn.recv(65536):
            pass
    except OSError:
        pass
    finally:
        conn.close()


# --------------------------------------------------------------------------
# ICMP traffic
# --------------------------------------------------------------------------
def run_icmp(dst, rate, duration):
    interval = 1.0 / rate
    start = time.time()
    out = subprocess.run(["ping", "-i", "%.3f" % interval, "-w", str(max(1, int(round(duration)))), dst],
                         stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                         universal_newlines=True).stdout
    sent = re.search(r"(\d+) packets transmitted", out)
    received = re.search(r"(\d+) received", out)
    rtt = re.search(r"= [\d.]+/([\d.]+)/", out)
    return report({"mode": "icmp", "dst": dst, "rate": rate, "start": start, "end": time.time(),
                   "sent": int(sent.group(1)) if sent else 0,
                   "received": int(received.group(1)) if received else 0,
                   "avg_rtt_ms": float(rtt.group(1)) if rtt else None})


# --------------------------------------------------------------------------
# normal TCP traffic: one connection, --rate messages per second
# --------------------------------------------------------------------------
def run_tcp(dst, port, rate, duration, size):
    payload = b"N" * size
    start = time.time()
    sent, error = 0, None
    try:
        sock = socket.create_connection((dst, port), timeout=3)
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        next_send = start
        while time.time() - start < duration:
            sock.sendall(payload)
            sent += 1
            next_send += 1.0 / rate
            time.sleep(max(0.0, next_send - time.time()))
        sock.close()
    except OSError as exc:
        error = str(exc)
    return report({"mode": "tcp", "dst": dst, "port": port, "rate": rate, "start": start,
                   "end": time.time(), "messages": sent, "bytes": sent * size, "error": error})


# --------------------------------------------------------------------------
# high-rate TCP traffic: --rate new connection attempts per second
# --------------------------------------------------------------------------
def run_flood(dst, port, rate, duration, hold=1.0):
    """Each attempt is a non-blocking connect(), which sends a SYN at once from a
    new source port. Sockets are closed after `hold` seconds; a socket that was
    connected by then counts as an established connection."""
    open_socks = []                      # (socket, creation time)
    attempts = established = 0
    loop_start = time.time()
    first_syn_time = None

    def close(sock):
        nonlocal established
        try:
            sock.getpeername()           # succeeds only if the handshake completed
            established += 1
        except OSError:
            pass
        sock.close()

    while True:
        now = time.time()
        if now - loop_start >= duration:
            break
        due = int((now - loop_start) * rate) + 1     # attempts that should exist by now
        while attempts < due:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.setblocking(False)
            if first_syn_time is None:
                first_syn_time = time.time()
            sock.connect_ex((dst, port))
            open_socks.append((sock, now))
            attempts += 1
        while open_socks and now - open_socks[0][1] >= hold:
            close(open_socks.pop(0)[0])
        time.sleep(min(0.005, 1.0 / rate))
    for sock, _ in open_socks:
        close(sock)
    return report({"mode": "flood", "dst": dst, "port": port, "rate": rate,
                   "start": first_syn_time if first_syn_time is not None else loop_start,
                   "end": time.time(), "attempts": attempts, "established": established})


# --------------------------------------------------------------------------
# helpers used by experiment.py (host = Mininet host object)
# --------------------------------------------------------------------------
def command(mode, **options):
    args = [sys.executable, SCRIPT, mode]
    for key, value in options.items():
        args += ["--" + key.replace("_", "-"), str(value)]
    return args


def start_on_host(host, mode, **options):
    """Start a mode in the background on a Mininet host; returns the process."""
    return host.popen(command(mode, **options), stdout=subprocess.PIPE,
                      stderr=subprocess.STDOUT, universal_newlines=True)


def result_of(process, timeout=None):
    """Wait for a process started with start_on_host() and return its RESULT dict."""
    output, _ = process.communicate(timeout=timeout)
    for line in output.splitlines():
        if line.startswith("RESULT "):
            return json.loads(line[len("RESULT "):])
    return {"error": output.strip()[-300:]}


def run_on_host(host, mode, **options):
    """Run a mode on a Mininet host until it finishes; returns its RESULT dict."""
    return result_of(start_on_host(host, mode, **options))


def main():
    parser = argparse.ArgumentParser(description="NetGuardian traffic generator (Task 3).")
    sub = parser.add_subparsers(dest="mode")
    sub.required = True

    p = sub.add_parser("server", help="TCP service on the Enterprise Server")
    p.add_argument("--port", type=int, default=5001)

    p = sub.add_parser("icmp", help="ICMP echo traffic")
    p.add_argument("--dst", required=True)
    p.add_argument("--rate", type=float, default=5, help="packets per second")
    p.add_argument("--duration", type=float, default=10, help="seconds")

    p = sub.add_parser("tcp", help="normal TCP traffic (one connection)")
    p.add_argument("--dst", required=True)
    p.add_argument("--port", type=int, default=5001, help="TCP destination port")
    p.add_argument("--rate", type=float, default=20, help="messages per second")
    p.add_argument("--duration", type=float, default=10, help="seconds")
    p.add_argument("--size", type=int, default=1000, help="bytes per message")

    p = sub.add_parser("flood", help="controlled high-rate TCP traffic (new connections)")
    p.add_argument("--dst", required=True)
    p.add_argument("--port", type=int, default=5001, help="TCP destination port")
    p.add_argument("--rate", type=float, default=100, help="new connection attempts per second")
    p.add_argument("--duration", type=float, default=10, help="seconds")

    args = parser.parse_args()
    if args.mode != "server" and args.rate <= 0:
        parser.error("--rate must be positive")
    if args.mode == "server":
        run_server(args.port)
    elif args.mode == "icmp":
        run_icmp(args.dst, args.rate, args.duration)
    elif args.mode == "tcp":
        run_tcp(args.dst, args.port, args.rate, args.duration, args.size)
    else:
        run_flood(args.dst, args.port, args.rate, args.duration)


if __name__ == "__main__":
    main()
