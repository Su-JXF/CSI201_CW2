#!/usr/bin/env python3
"""
experiment.py - Task 5: system integration and performance evaluation.

Integrates topology.py (Task 1), controller.py (Tasks 2 and 4),
monitoring.py and traffic_generator.py (Task 3). Each "session" is a fresh
deployment: the Ryu controller process is started, the Fig. 1 network is
built, the test runs, and everything is stopped and cleaned again.

  sudo python3 experiment.py               # demonstration once + 5 evaluation runs
  sudo python3 experiment.py --demo-only   # only the functional demonstration
  sudo python3 experiment.py --runs-only   # only the 5 evaluation runs

1) Functional demonstration (once) - results/demo/
   checks, with PASS/FAIL, that
     the topology is deployed and the required hosts are reachable;
     MAC learning and OpenFlow rule installation work;
     the Table 2 policy is enforced (h6 -> h7 blocked, others allowed);
     monitoring and statistics collection work (ICMP and TCP traffic);
     controlled high-rate TCP traffic is generated from h8 (low rate first: no alert);
     abnormal traffic is detected and mitigated, legitimate traffic still
     reaches h7, and h8 is restored after the mitigation timeout.
   Evidence (flow tables, ping output, CSV files, graphs) is saved there.

2) Performance evaluation (5 independent runs) - results/run_1 ... run_5/
   per run: average RTT h1 -> h7 during normal operation, peak number of
   active non-table-miss flow entries, intrusion detection time (start of the
   h8 attack -> security alert) and mitigation response time (alert -> DROP
   rule confirmed by every switch). Summary: results/performance_results.csv
   and results/performance_results.md (table with average and standard deviation).
"""

import argparse
import csv
import os
import re
import shutil
import statistics
import subprocess
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import monitoring  # noqa: E402
import topology  # noqa: E402
import traffic_generator as traffic  # noqa: E402
from netguardian_config import (CONTROLLER_PORT, DETECTION_THRESHOLD, HOSTS,  # noqa: E402
                                IDLE_TIMEOUT, MITIGATION_TIMEOUT, MONITOR_INTERVAL,
                                SERVER_TCP_PORT, SWITCHES, host_ip)

CODE_DIR = os.path.dirname(os.path.abspath(__file__))


# ==========================================================================
# One deployment of the whole platform
# ==========================================================================
class Session:
    def __init__(self, out_dir, args):
        self.out_dir = os.path.abspath(out_dir)
        self.args = args
        self.ryu = None
        self.net = None
        self.server = None
        self.background = []

    # ---- start / stop -----------------------------------------------------------
    def start(self):
        cleanup()
        if os.path.isdir(self.out_dir):
            shutil.rmtree(self.out_dir)
        os.makedirs(self.out_dir)
        self._start_controller()
        self.net = topology.build_network()
        topology.start_network(self.net)
        wait_until(lambda: all(topology.controller_connected(s) for s in SWITCHES), 20,
                   "switches did not connect to the controller")
        self.server = traffic.start_on_host(self.host("h7"), "server", port=SERVER_TCP_PORT)
        time.sleep(1)
        self.start_time = time.time()

    def _start_controller(self):
        env = dict(os.environ,
                   NG_OUTPUT_DIR=self.out_dir,
                   NG_MONITOR_INTERVAL=str(self.args.interval),
                   NG_THRESHOLD=str(self.args.threshold),
                   NG_MITIGATION_TIMEOUT=str(self.args.mitigation_timeout))
        self.ryu_log = open(os.path.join(self.out_dir, "controller.log"), "w")
        self.ryu = subprocess.Popen([self.args.ryu_manager, "--ofp-tcp-listen-port",
                                     str(CONTROLLER_PORT), os.path.join(CODE_DIR, "controller.py")],
                                    cwd=CODE_DIR, env=env, stdout=self.ryu_log,
                                    stderr=subprocess.STDOUT)
        wait_until(lambda: port_listening(CONTROLLER_PORT) or self.ryu.poll() is not None, 20,
                   "Ryu controller did not start")
        if self.ryu.poll() is not None:
            raise RuntimeError("Ryu controller exited, see %s/controller.log" % self.out_dir)

    def stop(self):
        for proc in self.background + [self.server]:
            if proc is not None and proc.poll() is None:
                proc.kill()
        if self.net is not None:
            self.net.stop()
        if self.ryu is not None:
            self.ryu.terminate()
            self.ryu.wait()
            self.ryu_log.close()
        cleanup()

    # ---- helpers -------------------------------------------------------------
    def host(self, name):
        return self.net.get(name)

    def ping(self, src, dst, count=1, interval=0.2):
        """Ping between two hosts; returns (success, average RTT in ms, output)."""
        out = self.host(src).cmd("ping -c %d -i %.2f -W 1 %s" % (count, interval, host_ip(dst)))
        received = parse_int(r"(\d+) received", out)
        rtt = parse_float(r"= [\d.]+/([\d.]+)/", out)
        return received > 0, rtt, out.strip()

    def dump_flows(self, switch):
        return run(["ovs-ofctl", "-O", "OpenFlow13", "dump-flows", switch])

    def all_flows(self):
        return "\n".join("== %s ==\n%s" % (s, self.dump_flows(s)) for s in SWITCHES)

    def events(self):
        return monitoring.read_csv(os.path.join(self.out_dir, "security_events.csv"))

    def wait_event(self, name, since, timeout):
        """Wait for a security event logged at or after `since`; return its row or None."""
        found = []

        def check():
            found[:] = [e for e in self.events()
                        if e["event"] == name and float(e["timestamp"]) >= since]
            return bool(found)
        wait_until(check, timeout, None)
        return found[0] if found else None

    def controller_log(self):
        with open(os.path.join(self.out_dir, "controller.log")) as f:
            return f.read()

    def save(self, name, text):
        with open(os.path.join(self.out_dir, name), "a") as f:
            f.write(text.rstrip() + "\n\n")


# ==========================================================================
# 1) Functional demonstration
# ==========================================================================
class Checks:
    def __init__(self):
        self.results = []

    def add(self, task, name, passed, detail=""):
        self.results.append((task, name, bool(passed), detail))
        print("  [%s] %s: %s%s" % ("PASS" if passed else "FAIL", task, name,
                                   "  (%s)" % detail if detail else ""), flush=True)

    def text(self):
        lines = ["[%s] %s: %s%s" % ("PASS" if p else "FAIL", t, n, "  (%s)" % d if d else "")
                 for t, n, p, d in self.results]
        passed = sum(1 for r in self.results if r[2])
        lines.append("%d/%d checks passed" % (passed, len(self.results)))
        return "\n".join(lines)


def run_demo(args):
    print("\n=== Functional demonstration ===", flush=True)
    s = Session(os.path.join(args.out, "demo"), args)
    checks = Checks()
    try:
        s.start()

        # ---- 1. topology deployed, hosts reachable --------------------------------
        hosts_ok = all(s.host(n).IP() == host_ip(n) and s.host(n).MAC() == HOSTS[n][2] for n in HOSTS)
        checks.add("Task 1", "c0, s1-s3 and h1-h8 with Table 1 IP/MAC addresses",
                   len(s.net.switches) == 3 and len(s.net.hosts) == 8 and hosts_ok)
        checks.add("Task 1", "s1-s3 connected to the Ryu controller",
                   all(topology.controller_connected(sw) for sw in SWITCHES))
        protocols = [run(["ovs-vsctl", "get", "bridge", sw, "protocols"]) for sw in SWITCHES]
        checks.add("Task 1", "s1-s3 use OpenFlow 1.3", all("OpenFlow13" in p for p in protocols))

        failed = []
        for src in sorted(HOSTS):
            for dst in sorted(HOSTS):
                if src != dst and not s.ping(src, dst)[0]:
                    failed.append("%s->%s" % (src, dst))
        # h6 -> h7 is denied; h7 -> h6 echo replies travel h6 -> h7, so they are denied too.
        checks.add("Task 5", "all host pairs reachable except the denied h6<->h7",
                   sorted(failed) == ["h6->h7", "h7->h6"], "unreachable: %s" % ", ".join(failed))

        # ---- 2. MAC learning and rule installation -----------------------------------
        log = s.controller_log()
        flows = s.all_flows()
        s.save("evidence_flow_tables.txt", "### After the ping test (%s)\n%s"
               % (time.strftime("%H:%M:%S"), flows))
        checks.add("Task 2", "MAC learning visible in the controller log", "MAC learned" in log)
        checks.add("Task 2", "forwarding rules installed with idle_timeout=5",
                   "idle_timeout=%d" % IDLE_TIMEOUT in flows)

        # ---- 3. Table 2 policy ----------------------------------------------------------
        for src, dst, allowed in [("h1", "h7", True), ("h3", "h7", True), ("h5", "h7", True),
                                  ("h6", "h7", False), ("h6", "h1", True)]:
            ok, _rtt, out = s.ping(src, dst, count=3)
            s.save("evidence_pings.txt", "### %s ping %s\n%s" % (src, dst, out))
            checks.add("Task 2", "%s -> %s %s" % (src, dst, "allowed" if allowed else "blocked"),
                       ok == allowed)
        checks.add("Task 2", "h6 -> h7 DROP rule in the flow table",
                   "nw_src=%s,nw_dst=%s actions=drop" % (host_ip("h6"), host_ip("h7"))
                   in s.dump_flows("s3"))

        print("  waiting %ds for the dynamic rules to expire ..." % (IDLE_TIMEOUT + 3), flush=True)
        time.sleep(IDLE_TIMEOUT + 3)
        flows = s.all_flows()
        s.save("evidence_flow_tables.txt", "### After idle timeout (%s)\n%s"
               % (time.strftime("%H:%M:%S"), flows))
        checks.add("Task 2", "dynamic rules expired, table-miss rule remains",
                   "idle_timeout" not in flows and flows.count("actions=CONTROLLER") == 3)

        # ---- 4. traffic generation and monitoring ---------------------------------------------
        icmp = traffic.run_on_host(s.host("h1"), "icmp", dst=host_ip("h5"), rate=5, duration=5)
        checks.add("Task 3", "ICMP traffic h1 -> h5", icmp.get("received", 0) > 0,
                   "%s/%s echo replies" % (icmp.get("received"), icmp.get("sent")))
        tcp = traffic.run_on_host(s.host("h3"), "tcp", dst=host_ip("h7"), port=SERVER_TCP_PORT,
                                  rate=50, duration=5, size=1000)
        checks.add("Task 3", "normal TCP traffic h3 -> h7", tcp.get("messages", 0) > 0 and not tcp.get("error"),
                   "%s messages" % tcp.get("messages"))
        flow_rows = monitoring.read_csv(os.path.join(s.out_dir, "flow_stats.csv"))
        port_rows = monitoring.read_csv(os.path.join(s.out_dir, "port_stats.csv"))
        checks.add("Task 3", "flow and port statistics recorded in CSV", flow_rows and port_rows,
                   "%d flow rows, %d port rows" % (len(flow_rows), len(port_rows)))

        # ---- 5. security: low rate (no alert), then high rate ------------------------------------
        normal = traffic.start_on_host(s.host("h3"), "tcp", dst=host_ip("h7"), port=SERVER_TCP_PORT,
                                       rate=10, duration=args.attack_duration + 20)
        s.background.append(normal)
        low_start = time.time()
        low = traffic.run_on_host(s.host("h8"), "flood", dst=host_ip("h7"), port=SERVER_TCP_PORT,
                                  rate=args.low_rate, duration=args.attack_duration)
        time.sleep(2 * args.interval)
        checks.add("Task 4", "low-rate traffic from h8 (%g flows/s) does not trigger an alert" % args.low_rate,
                   s.wait_event("ALERT", low_start, 0) is None,
                   "%s attempts, %s established" % (low.get("attempts"), low.get("established")))

        attack = traffic.start_on_host(s.host("h8"), "flood", dst=host_ip("h7"), port=SERVER_TCP_PORT,
                                       rate=args.attack_rate, duration=args.attack_duration)
        s.background.append(attack)
        attack_start = time.time()
        alert = s.wait_event("ALERT", attack_start - 1, args.attack_duration)
        installed = s.wait_event("MITIGATION_INSTALLED", attack_start - 1, 5)
        checks.add("Task 3", "controlled high-rate TCP traffic from h8 (%g flows/s)" % args.attack_rate,
                   alert is not None)
        checks.add("Task 4", "high-rate traffic detected, security alert generated", alert is not None,
                   "rate %s flows/s > threshold %s" % (alert["rate_fps"], alert["threshold_fps"])
                   if alert else "")
        flows = s.all_flows()
        s.save("evidence_flow_tables.txt", "### During mitigation (%s)\n%s" % (time.strftime("%H:%M:%S"), flows))
        checks.add("Task 4", "high-priority DROP rule installed",
                   installed is not None and "priority=200" in flows and
                   "nw_src=%s,nw_dst=%s actions=drop" % (host_ip("h8"), host_ip("h7")) in flows)
        ok8, _, out8 = s.ping("h8", "h7", count=3)
        ok1, _, out1 = s.ping("h1", "h7", count=3)
        s.save("evidence_pings.txt", "### During mitigation: h8 ping h7\n%s\n\n### During mitigation: "
               "h1 ping h7\n%s" % (out8, out1))
        checks.add("Task 4", "h8 -> h7 blocked during mitigation", not ok8)
        checks.add("Task 4", "legitimate h1 -> h7 works during mitigation", ok1)
        traffic.result_of(attack)

        print("  waiting for the mitigation timeout (%ds) ..." % args.mitigation_timeout, flush=True)
        expired = s.wait_event("MITIGATION_EXPIRED", attack_start, args.mitigation_timeout + 15)
        ok8, _, out8 = s.ping("h8", "h7", count=3)
        s.save("evidence_pings.txt", "### After mitigation timeout: h8 ping h7\n%s" % out8)
        checks.add("Task 4", "h8 -> h7 restored after the mitigation timeout", expired is not None and ok8)
        checks.add("Task 4", "security_events.csv written", len(s.events()) >= 3,
                   ", ".join(e["event"] for e in s.events()))
        traffic.result_of(normal)
    except Exception as exc:     # report what went wrong but still clean up
        checks.add("Demo", "unexpected error", False, repr(exc))
    finally:
        s.stop()
    s.save("verification.txt", checks.text())
    for path in monitoring.plot_results(s.out_dir):
        print("  graph: %s" % path)
    print("  results in %s" % s.out_dir)
    return checks


# ==========================================================================
# 2) Performance evaluation (5 independent runs)
# ==========================================================================
METRICS = [("avg_rtt_ms", "Average end-to-end latency (RTT, ms)"),
           ("active_flows", "Active OpenFlow flows (peak)"),
           ("detection_time_s", "Intrusion detection time (s)"),
           ("mitigation_response_ms", "Mitigation response time (ms)")]


def run_once(args, run_id):
    print("\n=== Evaluation run %d/%d ===" % (run_id, args.runs), flush=True)
    s = Session(os.path.join(args.out, "run_%d" % run_id), args)
    result = {"run": run_id}
    try:
        s.start()
        # Normal operation: background TCP traffic h3 -> h7, RTT measured h1 -> h7.
        normal = traffic.start_on_host(s.host("h3"), "tcp", dst=host_ip("h7"), port=SERVER_TCP_PORT,
                                       rate=10, duration=args.attack_duration + 15)
        s.background.append(normal)
        s.ping("h1", "h7", count=2)                  # warm-up: ARP + forwarding rules
        _, rtt, out = s.ping("h1", "h7", count=args.rtt_count)
        s.save("evidence_pings.txt", "### Normal operation: h1 ping h7\n%s" % out)
        result["avg_rtt_ms"] = rtt

        # Security experiment: high-rate TCP traffic h8 -> h7.
        attack = traffic.start_on_host(s.host("h8"), "flood", dst=host_ip("h7"), port=SERVER_TCP_PORT,
                                       rate=args.attack_rate, duration=args.attack_duration)
        s.background.append(attack)
        alert = s.wait_event("ALERT", time.time() - 1, args.attack_duration + 5)
        installed = s.wait_event("MITIGATION_INSTALLED", time.time() - args.attack_duration - 5, 5)
        attack_result = traffic.result_of(attack)
        time.sleep(args.interval)
        if alert is None or installed is None or "start" not in attack_result:
            raise RuntimeError("attack was not detected/mitigated")
        result["detection_time_s"] = float(alert["timestamp"]) - attack_result["start"]
        result["mitigation_response_ms"] = float(installed["response_ms"])

        # Active flows: highest total of non-table-miss entries (all switches) in one interval.
        per_round = {}
        for row in monitoring.read_csv(os.path.join(s.out_dir, "flow_stats.csv")):
            per_round[row["round"]] = per_round.get(row["round"], 0) + int(row["active_flows"])
        result["active_flows"] = max(per_round.values()) if per_round else None
        s.save("evidence_flow_tables.txt", s.all_flows())
    except Exception as exc:
        print("  run %d failed: %r" % (run_id, exc), flush=True)
        result["error"] = repr(exc)
    finally:
        s.stop()
    monitoring.plot_results(s.out_dir)
    print("  " + ", ".join("%s=%s" % (k, fmt(result.get(k))) for k, _ in METRICS), flush=True)
    return result


def summarise(results, out_dir):
    good = [r for r in results if "error" not in r]
    path_csv = os.path.join(out_dir, "performance_results.csv")
    with open(path_csv, "w", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(["run"] + [k for k, _ in METRICS])
        for r in results:
            writer.writerow([r["run"]] + [fmt(r.get(k)) for k, _ in METRICS])
        for label, func in [("average", statistics.mean), ("std_dev", statistics.stdev)]:
            writer.writerow([label] + [fmt(stat(func, good, k)) for k, _ in METRICS])

    header = "| Run | " + " | ".join(title for _, title in METRICS) + " |"
    lines = [header, "|" + "---|" * (len(METRICS) + 1)]
    for r in results:
        lines.append("| %s | " % r["run"] + " | ".join(fmt(r.get(k)) for k, _ in METRICS) + " |")
    for label, func in [("**Average**", statistics.mean), ("Std. dev.", statistics.stdev)]:
        lines.append("| %s | " % label + " | ".join(fmt(stat(func, good, k)) for k, _ in METRICS) + " |")
    table = "\n".join(lines)
    with open(os.path.join(out_dir, "performance_results.md"), "w") as f:
        f.write(table + "\n")
    print("\n=== Performance evaluation (%d valid runs of %d) ===\n%s" % (len(good), len(results), table))
    print("Saved: %s" % path_csv)


def stat(func, rows, key):
    values = [r[key] for r in rows if r.get(key) is not None]
    if len(values) < (2 if func is statistics.stdev else 1):
        return None
    return func(values)


# ==========================================================================
# small utilities
# ==========================================================================
def fmt(value):
    if value is None:
        return "-"
    return "%.3f" % value if isinstance(value, float) else str(value)


def run(cmd):
    return subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                          universal_newlines=True).stdout.strip()


def cleanup():
    subprocess.run(["mn", "-c"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def port_listening(port):
    """True if a TCP socket is listening on `port` (reads /proc/net/tcp)."""
    for path in ("/proc/net/tcp", "/proc/net/tcp6"):
        try:
            with open(path) as f:
                for line in f.readlines()[1:]:
                    fields = line.split()
                    if fields[3] == "0A" and int(fields[1].split(":")[1], 16) == port:
                        return True
        except OSError:
            pass
    return False


def wait_until(condition, timeout, error):
    deadline = time.time() + timeout
    while True:
        if condition():
            return True
        if time.time() >= deadline:
            if error:
                raise RuntimeError(error)
            return False
        time.sleep(0.2)


def parse_int(pattern, text):
    match = re.search(pattern, text)
    return int(match.group(1)) if match else 0


def parse_float(pattern, text):
    match = re.search(pattern, text)
    return float(match.group(1)) if match else None


def main():
    parser = argparse.ArgumentParser(description="NetGuardian integration and evaluation (Task 5).")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--demo-only", action="store_true", help="only the functional demonstration")
    mode.add_argument("--runs-only", action="store_true", help="only the performance evaluation")
    parser.add_argument("--runs", type=int, default=5, help="number of evaluation runs")
    parser.add_argument("--interval", type=float, default=MONITOR_INTERVAL, help="monitoring interval (s)")
    parser.add_argument("--threshold", type=float, default=DETECTION_THRESHOLD,
                        help="detection threshold (new flows/s)")
    parser.add_argument("--mitigation-timeout", type=int, default=MITIGATION_TIMEOUT,
                        help="DROP rule hard timeout (s)")
    parser.add_argument("--attack-rate", type=float, default=50, help="h8 high-rate new connections/s")
    parser.add_argument("--low-rate", type=float, default=2, help="h8 low-rate new connections/s")
    parser.add_argument("--attack-duration", type=float, default=10, help="h8 traffic duration (s)")
    parser.add_argument("--rtt-count", type=int, default=20, help="pings for the RTT measurement")
    parser.add_argument("--out", default=os.path.join(CODE_DIR, "results"), help="results directory")
    parser.add_argument("--ryu-manager", default="ryu-manager", help="ryu-manager command")
    args = parser.parse_args()

    if os.geteuid() != 0:
        sys.exit("Mininet needs root: sudo python3 experiment.py")
    os.makedirs(args.out, exist_ok=True)

    if not args.runs_only:
        demo = run_demo(args)
        print("\n" + demo.text())
    if not args.demo_only:
        results = [run_once(args, i) for i in range(1, args.runs + 1)]
        summarise(results, args.out)


if __name__ == "__main__":
    main()
