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
import json
import os
import re
import statistics
import subprocess
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import monitoring  # noqa: E402
import topology  # noqa: E402
import traffic_generator as traffic  # noqa: E402
from netguardian_config import (CONTROLLER_PORT, COOKIE_FORWARDING,  # noqa: E402
                                DETECTION_THRESHOLD, HOSTS, IDLE_TIMEOUT,
                                MITIGATION_TIMEOUT, MONITOR_INTERVAL,
                                PRIORITY_MITIGATION, PRIORITY_POLICY,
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
            try:
                self.ryu.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.ryu.kill()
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

    def flows_by_switch(self):
        return {sw: self.dump_flows(sw) for sw in SWITCHES}

    def all_flows(self, by_switch=None):
        data = self.flows_by_switch() if by_switch is None else by_switch
        return "\n".join("== %s ==\n%s" % (s, data[s]) for s in SWITCHES)

    def events(self):
        return monitoring.read_csv(os.path.join(self.out_dir, "security_events.csv"))

    def wait_event(self, name, since, timeout, src_ip=None, dst_ip=None):
        """Wait for a security event logged at or after `since` (optionally
        filtered by source/destination IP); return its row or None."""
        found = []

        def check():
            matches = []
            for e in self.events():
                if e.get("event") != name:
                    continue
                if float(e["timestamp"]) < since:
                    continue
                if src_ip is not None and e.get("src_ip") != src_ip:
                    continue
                if dst_ip is not None and dst_ip not in e.get("dst_ips", "").split():
                    continue
                matches.append(e)
            found[:] = matches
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
# Flow-table and monitoring-data verification helpers
# ==========================================================================
def flow_lines(flow_text):
    """Return individual OpenFlow entry lines from `ovs-ofctl dump-flows` output."""
    lines = []
    for raw in flow_text.splitlines():
        line = raw.strip()
        if not line or line.startswith("OFPST_FLOW") or line.startswith("NXST_FLOW"):
            continue
        lines.append(line)
    return lines


def has_drop_rule(flow_text, priority, src_ip, dst_ip, hard_timeout=None):
    """True if a single flow entry matches priority, src/dst IP, DROP action,
    and (when given) exact hard_timeout."""
    prio_pat = r"\bpriority=%d\b" % priority
    src_pat = r"\bnw_src=%s(?=[,\s]|$)" % re.escape(src_ip)
    dst_pat = r"\bnw_dst=%s(?=[,\s]|$)" % re.escape(dst_ip)
    drop_pat = r"\bactions=drop\b"
    hard_pat = (r"\bhard_timeout=%d\b" % hard_timeout) if hard_timeout is not None else None
    for line in flow_lines(flow_text):
        if (re.search(prio_pat, line) and re.search(src_pat, line) and
                re.search(dst_pat, line) and re.search(drop_pat, line) and
                (hard_pat is None or re.search(hard_pat, line))):
            return True
    return False


def forwarding_rules_valid(sw_flows, expected_idle):
    """Verify every dynamically installed forwarding entry (COOKIE_FORWARDING)
    across all switches has `idle_timeout=<expected_idle>`, and at least one exists."""
    cookie_pat = r"\bcookie=0x0*%x\b" % COOKIE_FORWARDING
    idle_pat = r"\bidle_timeout=%d\b" % expected_idle
    total_fwd = 0
    for sw in SWITCHES:
        for line in flow_lines(sw_flows.get(sw, "")):
            if re.search(cookie_pat, line):
                total_fwd += 1
                if not re.search(idle_pat, line):
                    return False, "%s forwarding entry missing idle_timeout=%d" % (sw, expected_idle)
    if total_fwd == 0:
        return False, "no dynamic forwarding entries observed"
    return True, "%d dynamic forwarding entries verified across s1-s3" % total_fwd


def forwarding_rules_expired(sw_flows):
    """Verify on every switch that dynamic forwarding entries expired while
    the permanent table-miss entry (priority=0 -> CONTROLLER) remains."""
    cookie_pat = r"\bcookie=0x0*%x\b" % COOKIE_FORWARDING
    for sw in SWITCHES:
        lines = flow_lines(sw_flows.get(sw, ""))
        has_dynamic = any(re.search(cookie_pat, ln) or "idle_timeout=" in ln for ln in lines)
        has_miss = any(re.search(r"\bpriority=0\b", ln) and "actions=CONTROLLER" in ln for ln in lines)
        if has_dynamic:
            return False, "%s still has dynamic forwarding entries" % sw
        if not has_miss:
            return False, "%s missing table-miss entry" % sw
    return True, "s1-s3 dynamic rules expired, table-miss intact"


def complete_round_peak_flows(flow_rows, expected_switches=SWITCHES):
    """Peak sum of active_flows across complete rounds where every switch reported."""
    required = set(expected_switches)
    per_round = {}
    for row in flow_rows:
        rnd = int(row["round"])
        per_round.setdefault(rnd, {})[row["switch"]] = int(row["active_flows"])
    totals = [sum(sw_map[s] for s in required)
              for sw_map in per_round.values() if required.issubset(sw_map.keys())]
    return max(totals) if totals else None


def min_port_rounds(port_rows, expected_switches=SWITCHES):
    """Minimum number of distinct rounds present per switch in port_stats.csv."""
    rounds_by_sw = {sw: set() for sw in expected_switches}
    for row in port_rows:
        sw = row["switch"]
        if sw in rounds_by_sw:
            rounds_by_sw[sw].add(int(row["round"]))
    return min((len(r) for r in rounds_by_sw.values()), default=0)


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

    def all_passed(self):
        return bool(self.results) and all(r[2] for r in self.results)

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
    h6_ip, h7_ip, h8_ip = host_ip("h6"), host_ip("h7"), host_ip("h8")
    os.makedirs(s.out_dir)
    try:
        s.start()

        # ---- 1. topology deployed, hosts reachable --------------------------------
        s.save("evidence_openflow.txt", topology.openflow_report(s.net))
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
        sw_flows = s.flows_by_switch()
        s.save("evidence_flow_tables.txt", "### After the ping test (%s)\n%s"
               % (time.strftime("%H:%M:%S"), s.all_flows(sw_flows)))
        checks.add("Task 2", "MAC learning visible in the controller log", "MAC learned" in log)
        fwd_ok, fwd_detail = forwarding_rules_valid(sw_flows, IDLE_TIMEOUT)
        checks.add("Task 2", "all dynamic forwarding rules installed with idle_timeout=%d" % IDLE_TIMEOUT,
                   fwd_ok, fwd_detail)

        # ---- 3. Table 2 policy ----------------------------------------------------------
        for src, dst, allowed in [("h1", "h7", True), ("h3", "h7", True), ("h5", "h7", True),
                                  ("h6", "h7", False), ("h6", "h1", True)]:
            ok, _rtt, out = s.ping(src, dst, count=3)
            s.save("evidence_pings.txt", "### %s ping %s\n%s" % (src, dst, out))
            checks.add("Task 2", "%s -> %s %s" % (src, dst, "allowed" if allowed else "blocked"),
                       ok == allowed)
        policy_flows = s.flows_by_switch()
        policy_ok = all(has_drop_rule(policy_flows[sw], PRIORITY_POLICY, h6_ip, h7_ip) for sw in SWITCHES)
        checks.add("Task 2", "h6 -> h7 permanent DROP rule in s1-s3 flow tables", policy_ok)

        print("  waiting for dynamic rules (idle_timeout=%ds) to expire ..." % IDLE_TIMEOUT, flush=True)
        time.sleep(IDLE_TIMEOUT + 2)
        # Linux neighbor discovery may send a unicast ARP probe ~5s after the last ping,
        # installing a brief arp entry with idle_timeout=5; poll until all dynamic rules expire.
        wait_until(lambda: forwarding_rules_expired(s.flows_by_switch())[0], IDLE_TIMEOUT + 10, None)
        after_idle = s.flows_by_switch()
        s.save("evidence_flow_tables.txt", "### After idle timeout (%s)\n%s"
               % (time.strftime("%H:%M:%S"), s.all_flows(after_idle)))
        exp_ok, exp_detail = forwarding_rules_expired(after_idle)
        checks.add("Task 2", "dynamic rules expired on s1-s3, table-miss remains", exp_ok, exp_detail)

        # ---- 4. traffic generation and monitoring ---------------------------------------------
        icmp = traffic.run_on_host(s.host("h1"), "icmp", dst=host_ip("h5"), rate=5, duration=5)
        s.save("evidence_traffic.txt", "### ICMP h1 -> h5\n" + json.dumps(icmp))
        checks.add("Task 3", "ICMP traffic h1 -> h5", icmp.get("received", 0) > 0,
                   "%s/%s echo replies" % (icmp.get("received"), icmp.get("sent")))
        tcp = traffic.run_on_host(s.host("h3"), "tcp", dst=h7_ip, port=SERVER_TCP_PORT,
                                  rate=50, duration=5, size=1000)
        s.save("evidence_traffic.txt", "### Normal TCP h3 -> h7\n" + json.dumps(tcp))
        checks.add("Task 3", "normal TCP traffic h3 -> h7", tcp.get("messages", 0) > 0 and not tcp.get("error"),
                   "%s messages" % tcp.get("messages"))
        flow_rows = monitoring.read_csv(os.path.join(s.out_dir, "flow_stats.csv"))
        port_rows = monitoring.read_csv(os.path.join(s.out_dir, "port_stats.csv"))
        peak_ok = complete_round_peak_flows(flow_rows) is not None
        port_rounds = min_port_rounds(port_rows)
        checks.add("Task 3", "complete flow stats and >=2 port-stats rounds recorded in CSV",
                   peak_ok and port_rounds >= 2,
                   "%d flow rows, %d port rows (min %d rounds/switch)"
                   % (len(flow_rows), len(port_rows), port_rounds))

        # ---- 5. security: low rate (no alert), then high rate ------------------------------------
        normal = traffic.start_on_host(s.host("h3"), "tcp", dst=h7_ip, port=SERVER_TCP_PORT,
                                       rate=10, duration=args.attack_duration + args.mitigation_timeout + 15)
        s.background.append(normal)
        low_start = time.time()
        low = traffic.run_on_host(s.host("h8"), "flood", dst=h7_ip, port=SERVER_TCP_PORT,
                                  rate=args.low_rate, duration=args.attack_duration)
        s.save("evidence_traffic.txt", "### Low-rate h8 -> h7\n" + json.dumps(low))
        time.sleep(2 * args.interval)
        low_alert = s.wait_event("ALERT", low_start, 0, src_ip=h8_ip, dst_ip=h7_ip)
        checks.add("Task 4", "low-rate traffic from h8 (%g flows/s) sent without triggering alert" % args.low_rate,
                   low.get("established", 0) > 0 and not low.get("error") and low_alert is None,
                   "%s attempts, %s established" % (low.get("attempts"), low.get("established")))

        attack_start = round(time.time(), 3)
        attack = traffic.start_on_host(s.host("h8"), "flood", dst=h7_ip, port=SERVER_TCP_PORT,
                                       rate=args.attack_rate, duration=args.attack_duration)
        s.background.append(attack)
        alert = s.wait_event("ALERT", attack_start, args.attack_duration + 5,
                             src_ip=h8_ip, dst_ip=h7_ip)
        inst_since = float(alert["timestamp"]) if alert else attack_start
        installed = s.wait_event("MITIGATION_INSTALLED", inst_since, 5,
                                 src_ip=h8_ip, dst_ip=h7_ip)
        mit_flows = s.flows_by_switch()
        s.save("evidence_flow_tables.txt", "### During mitigation (%s)\n%s"
               % (time.strftime("%H:%M:%S"), s.all_flows(mit_flows)))
        drop_installed = all(has_drop_rule(mit_flows[sw], PRIORITY_MITIGATION, h8_ip, h7_ip,
                                           hard_timeout=args.mitigation_timeout)
                             for sw in SWITCHES)
        ok8, _, out8 = s.ping("h8", "h7", count=3)
        ok1, _, out1 = s.ping("h1", "h7", count=3)
        s.save("evidence_pings.txt", "### During mitigation: h8 ping h7\n%s\n\n### During mitigation: "
               "h1 ping h7\n%s" % (out8, out1))
        attack_result = traffic.result_of(attack)
        s.save("evidence_traffic.txt", "### High-rate h8 -> h7\n" + json.dumps(attack_result))
        checks.add("Task 3", "controlled high-rate TCP traffic from h8 (%g flows/s)" % args.attack_rate,
                   attack_result.get("attempts", 0) > 0 and not attack_result.get("error"),
                   "%s attempts, %s established" % (attack_result.get("attempts"),
                                                    attack_result.get("established")))
        checks.add("Task 4", "high-rate traffic detected, security alert generated", alert is not None,
                   "rate %s flows/s > threshold %s" % (alert["rate_fps"], alert["threshold_fps"])
                   if alert else "")
        checks.add("Task 4", "high-priority temporary DROP rule installed on s1-s3",
                   installed is not None and drop_installed)
        checks.add("Task 4", "h8 -> h7 blocked during mitigation", not ok8)
        checks.add("Task 4", "legitimate h1 -> h7 works during mitigation", ok1)

        print("  waiting for the mitigation timeout (%ds) ..." % args.mitigation_timeout, flush=True)
        exp_since = float(installed["timestamp"]) if installed else attack_start
        expired = s.wait_event("MITIGATION_EXPIRED", exp_since, args.mitigation_timeout + 15,
                               src_ip=h8_ip, dst_ip=h7_ip)
        rec_flows = s.flows_by_switch()
        s.save("evidence_flow_tables.txt", "### After mitigation timeout (%s)\n%s"
               % (time.strftime("%H:%M:%S"), s.all_flows(rec_flows)))
        drop_gone = not any(has_drop_rule(rec_flows[sw], PRIORITY_MITIGATION, h8_ip, h7_ip)
                            for sw in SWITCHES)
        ok8, _, out8 = s.ping("h8", "h7", count=3)
        s.save("evidence_pings.txt", "### After mitigation timeout: h8 ping h7\n%s" % out8)
        checks.add("Task 4", "temporary DROP rule removed from s1-s3 after hard_timeout",
                   expired is not None and drop_gone)
        checks.add("Task 4", "h8 -> h7 restored after the mitigation timeout", expired is not None and ok8)
        checks.add("Task 4", "security_events.csv written", len(s.events()) >= 3,
                   ", ".join(e["event"] for e in s.events()))
        traffic.result_of(normal)
    except Exception as exc:     # report what went wrong but still clean up
        checks.add("Demo", "unexpected error", False, repr(exc))
    finally:
        s.stop()
    graphs = monitoring.plot_results(s.out_dir)
    checks.add("Task 3", "both monitoring graphs generated from recorded CSVs",
               len(graphs) == 2, ", ".join(os.path.basename(g) for g in graphs))
    s.save("verification.txt", checks.text())
    for path in graphs:
        print("  graph: %s" % path)
    print("  results in %s" % s.out_dir)
    return checks


# ==========================================================================
# 2) Performance evaluation (5 independent runs)
# ==========================================================================
METRICS = [("avg_rtt_ms", "Average end-to-end latency (RTT, ms)"),
           ("active_flows", "Active OpenFlow flows (peak, complete rounds s1-s3)"),
           ("detection_time_s", "Intrusion detection time (s)"),
           ("mitigation_response_ms", "Mitigation response time (ms)")]


def run_once(args, run_id):
    print("\n=== Evaluation run %d/%d ===" % (run_id, args.runs), flush=True)
    s = Session(os.path.join(args.out, "run_%d" % run_id), args)
    result = {"run": run_id}
    h7_ip, h8_ip = host_ip("h7"), host_ip("h8")
    os.makedirs(s.out_dir)
    try:
        s.start()
        # Normal operation: background TCP traffic h3 -> h7, RTT measured h1 -> h7.
        normal = traffic.start_on_host(s.host("h3"), "tcp", dst=h7_ip, port=SERVER_TCP_PORT,
                                       rate=10, duration=args.attack_duration + args.mitigation_timeout + 5)
        s.background.append(normal)
        s.ping("h1", "h7", count=2)                  # warm-up: ARP + forwarding rules
        ok_rtt, rtt, out = s.ping("h1", "h7", count=args.rtt_count)
        s.save("evidence_pings.txt", "### Normal operation: h1 ping h7\n%s" % out)
        if not ok_rtt or rtt is None or rtt < 0:
            raise RuntimeError("valid baseline RTT measurement failed")
        result["avg_rtt_ms"] = rtt

        # Security experiment: high-rate TCP traffic h8 -> h7.
        attack_start = round(time.time(), 3)
        attack = traffic.start_on_host(s.host("h8"), "flood", dst=h7_ip, port=SERVER_TCP_PORT,
                                       rate=args.attack_rate, duration=args.attack_duration)
        s.background.append(attack)
        alert = s.wait_event("ALERT", attack_start, args.attack_duration + 5,
                             src_ip=h8_ip, dst_ip=h7_ip)
        if alert is None:
            raise RuntimeError("attack from h8 was not detected")
        installed = s.wait_event("MITIGATION_INSTALLED", float(alert["timestamp"]), 5,
                                 src_ip=h8_ip, dst_ip=h7_ip)
        if installed is None:
            raise RuntimeError("mitigation DROP rule was not confirmed")

        mit_flows = s.flows_by_switch()
        s.save("evidence_flow_tables.txt", "### During mitigation (%s)\n%s"
               % (time.strftime("%H:%M:%S"), s.all_flows(mit_flows)))
        if not all(has_drop_rule(mit_flows[sw], PRIORITY_MITIGATION, h8_ip, h7_ip,
                                 hard_timeout=args.mitigation_timeout) for sw in SWITCHES):
            raise RuntimeError("mitigation DROP rule missing on one or more switches")
        ok8_mit, _, out8_mit = s.ping("h8", "h7", count=3)
        ok1_mit, _, out1_mit = s.ping("h1", "h7", count=3)
        s.save("evidence_pings.txt", "### During mitigation: h8 ping h7\n%s\n\n### During mitigation: "
               "h1 ping h7\n%s" % (out8_mit, out1_mit))
        if ok8_mit or not ok1_mit:
            raise RuntimeError("mitigation isolation check failed (h8_ok=%s, h1_ok=%s)"
                               % (ok8_mit, ok1_mit))

        attack_result = traffic.result_of(attack)
        s.save("evidence_traffic.txt", "### High-rate h8 -> h7\n" + json.dumps(attack_result))
        if attack_result.get("attempts", 0) <= 0 or "start" not in attack_result:
            raise RuntimeError("high-rate traffic generator failed")

        detection_time_s = float(alert["timestamp"]) - attack_result["start"]
        mitigation_response_ms = float(installed["response_ms"])
        if detection_time_s < 0 or mitigation_response_ms < 0:
            raise RuntimeError("invalid negative timing (detection=%.3fs, mitigation=%.3fms)"
                               % (detection_time_s, mitigation_response_ms))
        result["detection_time_s"] = detection_time_s
        result["mitigation_response_ms"] = mitigation_response_ms

        # Recovery: wait for the hard timeout, then check the DROP rule is gone and h8 reaches h7 again.
        expired = s.wait_event("MITIGATION_EXPIRED", float(installed["timestamp"]),
                               args.mitigation_timeout + 15, src_ip=h8_ip, dst_ip=h7_ip)
        if expired is None:
            raise RuntimeError("mitigation did not expire within timeout")
        rec_flows = s.flows_by_switch()
        s.save("evidence_flow_tables.txt", "### After mitigation timeout (%s)\n%s"
               % (time.strftime("%H:%M:%S"), s.all_flows(rec_flows)))
        if any(has_drop_rule(rec_flows[sw], PRIORITY_MITIGATION, h8_ip, h7_ip) for sw in SWITCHES):
            raise RuntimeError("temporary DROP rule still present after mitigation expiry")
        ok8_rec, _, out8_rec = s.ping("h8", "h7", count=3)
        s.save("evidence_pings.txt", "### After mitigation timeout: h8 ping h7\n%s" % out8_rec)
        if not ok8_rec:
            raise RuntimeError("h8 -> h7 connectivity did not recover after timeout")

        time.sleep(args.interval)
        flow_rows = monitoring.read_csv(os.path.join(s.out_dir, "flow_stats.csv"))
        peak_flows = complete_round_peak_flows(flow_rows)
        if peak_flows is None:
            raise RuntimeError("no complete flow-statistics rounds recorded across s1-s3")
        result["active_flows"] = peak_flows
        traffic.result_of(normal)
    except Exception as exc:
        print("  run %d failed: %r" % (run_id, exc), flush=True)
        result["error"] = repr(exc)
    finally:
        s.stop()
    monitoring.plot_results(s.out_dir)
    print("  " + ", ".join("%s=%s" % (k, fmt(result.get(k))) for k, _ in METRICS), flush=True)
    return result


def is_valid_run(r):
    if "error" in r:
        return False
    for key, _ in METRICS:
        val = r.get(key)
        if val is None or val < 0:
            return False
    return True


def summarise(results, out_dir, expected_runs):
    good = [r for r in results if is_valid_run(r)]
    complete = len(good) == len(results) == expected_runs == 5
    path_csv = os.path.join(out_dir, "performance_results.csv")
    with open(path_csv, "w", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(["run"] + [k for k, _ in METRICS] + ["status"])
        for r in results:
            status = "VALID" if is_valid_run(r) else ("INVALID: " + r.get("error", "incomplete metrics"))
            writer.writerow([r["run"]] + [fmt(r.get(k)) for k, _ in METRICS] + [status])
        if complete:
            for label, func in [("average", statistics.mean), ("std_dev", statistics.stdev)]:
                writer.writerow([label] + [fmt(stat(func, good, k)) for k, _ in METRICS] + [""])

    header = "| Run | " + " | ".join(title for _, title in METRICS) + " | Status |"
    lines = [header, "|" + "---|" * (len(METRICS) + 2)]
    for r in results:
        status = "VALID" if is_valid_run(r) else ("INVALID (%s)" % r.get("error", "incomplete"))
        lines.append("| %s | " % r["run"] + " | ".join(fmt(r.get(k)) for k, _ in METRICS) + " | %s |" % status)
    if complete:
        for label, func in [("**Average**", statistics.mean), ("Std. dev.", statistics.stdev)]:
            lines.append("| %s | " % label + " | ".join(fmt(stat(func, good, k)) for k, _ in METRICS) + " | |")
    table = "\n".join(lines)
    with open(os.path.join(out_dir, "performance_results.md"), "w") as f:
        f.write(table + "\n")
    print("\n=== Performance evaluation (%d valid runs of %d) ===\n%s" % (len(good), expected_runs, table))
    if not complete:
        print("ERROR: Final average requires exactly five complete valid runs.")
    print("Saved: %s" % path_csv)
    return complete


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
                    if len(fields) >= 4 and fields[3] == "0A" and int(fields[1].split(":")[1], 16) == port:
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
    parser.add_argument("--out", default=None,
                        help="results directory (default: results/<MMDD-HHMMSS>)")
    parser.add_argument("--ryu-manager", default="ryu-manager", help="ryu-manager command")
    args = parser.parse_args()

    if os.geteuid() != 0:
        sys.exit("Mininet needs root: sudo python3 experiment.py")
    if not args.demo_only and args.runs != 5:
        parser.error("Coursework II performance evaluation requires exactly five runs")
    if args.out is None:   # one folder per execution, e.g. results/1209-1530
        stamp = time.strftime("%m%d-%H%M")
        args.out = os.path.join(CODE_DIR, "results", stamp)
        if os.path.lexists(args.out):
            args.out = os.path.join(CODE_DIR, "results", time.strftime("%m%d-%H%M%S"))
    print("Results directory: %s" % args.out, flush=True)
    os.makedirs(args.out, exist_ok=True)
    planned = ([] if args.runs_only else ["demo"]) + (
        [] if args.demo_only else ["run_%d" % i for i in range(1, 6)]
    )
    if any(os.path.lexists(os.path.join(args.out, name)) for name in planned):
        parser.error("experiment results already exist; use a fresh --out directory")

    if not args.runs_only:
        demo = run_demo(args)
        print("\n" + demo.text())
        if not demo.all_passed():
            sys.exit("Demonstration checks failed. See verification.txt.")
    if not args.demo_only:
        results = [run_once(args, i) for i in range(1, args.runs + 1)]
        if not summarise(results, args.out, args.runs):
            sys.exit(1)


if __name__ == "__main__":
    main()
