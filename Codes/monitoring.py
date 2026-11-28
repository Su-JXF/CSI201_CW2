#!/usr/bin/env python3
"""
monitoring.py - Task 3: network monitoring and graph generation.

Part 1 - NetworkMonitor (Ryu application)
  controller.py loads it automatically (Ryu _CONTEXTS), so the normal start
  command `ryu-manager --ofp-tcp-listen-port 6633 controller.py` also starts
  the monitor. Every MONITOR_INTERVAL seconds it:
    1. sends an OpenFlow flow-statistics request and a port-statistics request
       to every connected switch (s1-s3);
    2. writes one row per switch to flow_stats.csv (timestamp, switch,
       active flows, packet count, byte count, flow duration) and one row per
       switch port to port_stats.csv (cumulative counters + change since the
       previous interval);
    3. tells its listeners that a monitoring interval has ended (the intrusion
       detection in controller.py evaluates the new-flow rate at this moment).

Part 2 - Graph generation (command line)
    python3 monitoring.py plot results/demo
  reads the CSV files of a results directory and draws two labelled graphs:
    active_flows.png   - active (non-table-miss) OpenFlow flow entries over time
    traffic_volume.png - traffic volume received by each switch over time
  Security events (alert, mitigation, restore) are marked on both graphs.
  matplotlib is used when it is installed; otherwise the same graphs are
  written as .svg files using only the Python standard library.
"""

import argparse
import csv
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from netguardian_config import MONITOR_INTERVAL, OUTPUT_DIR, PRIORITY_TABLE_MISS  # noqa: E402

FLOW_FIELDS = ["timestamp", "round", "switch", "active_flows", "packet_count",
               "byte_count", "avg_duration_s", "max_duration_s"]
PORT_FIELDS = ["timestamp", "round", "switch", "port", "rx_packets", "tx_packets",
               "rx_bytes", "tx_bytes", "rx_bytes_delta", "tx_bytes_delta",
               "rx_dropped", "tx_dropped"]
COUNTER_UNAVAILABLE = 0xffffffffffffffff   # OpenFlow: counter value not available


class CsvLog:
    """Append-only CSV file; each row is flushed at once so other programs
    (experiment.py) can read the file while the controller is running."""

    def __init__(self, path, fields):
        directory = os.path.dirname(path)
        if directory:
            os.makedirs(directory, exist_ok=True)
        self.fields = fields
        self._file = open(path, "w", newline="")
        self._writer = csv.DictWriter(self._file, fieldnames=fields)
        self._writer.writeheader()
        self._file.flush()

    def write(self, row):
        self._writer.writerow(row)
        self._file.flush()


def switch_name(dpid):
    """Mininet gives switch sN the datapath ID N."""
    return "s%d" % dpid


# ==========================================================================
# Part 1 - Ryu monitoring application
# ==========================================================================
try:
    from ryu.base import app_manager
    from ryu.controller import ofp_event
    from ryu.controller.handler import (DEAD_DISPATCHER, MAIN_DISPATCHER,
                                        set_ev_cls)
    from ryu.lib import hub
    from ryu.ofproto import ofproto_v1_3
except ImportError:      # plotting does not need Ryu
    app_manager = None

if app_manager is not None:

    class NetworkMonitor(app_manager.RyuApp):
        """Periodically collects OpenFlow flow and port statistics."""

        OFP_VERSIONS = [ofproto_v1_3.OFP_VERSION]

        def __init__(self, *args, **kwargs):
            super(NetworkMonitor, self).__init__(*args, **kwargs)
            self.interval = MONITOR_INTERVAL
            self.datapaths = {}      # dpid -> datapath of every connected switch
            self.round = 0           # monitoring interval counter
            self.round_time = None   # time the current round's requests were sent
            self.flow_entries = {}   # dpid -> flow entries of the latest complete reply
            self._flow_parts = {}    # dpid -> parts of a multipart flow reply
            self._port_parts = {}    # dpid -> parts of a multipart port reply
            self._last_port = {}     # (dpid, port) -> (rx_bytes, tx_bytes) of last round
            self._listeners = []     # functions called when an interval ends

            self.flow_csv = CsvLog(os.path.join(OUTPUT_DIR, "flow_stats.csv"), FLOW_FIELDS)
            self.port_csv = CsvLog(os.path.join(OUTPUT_DIR, "port_stats.csv"), PORT_FIELDS)
            self.logger.info("Monitor: polling flow/port statistics every %.1f s -> %s",
                             self.interval, os.path.abspath(OUTPUT_DIR))
            self._thread = hub.spawn(self._poll_loop)

        # ---- interface used by controller.py ---------------------------------
        def add_listener(self, callback):
            """callback(timestamp) is called at the end of every monitoring interval."""
            self._listeners.append(callback)

        def active_flow_count(self):
            """Active non-table-miss flow entries on all switches (latest replies)."""
            return sum(1 for entries in self.flow_entries.values()
                       for stat in entries if stat.priority != PRIORITY_TABLE_MISS)

        def flow_entries_from(self, src_ip):
            """Active flow entries whose match has ipv4_src == src_ip (latest replies)."""
            return sum(1 for entries in self.flow_entries.values()
                       for stat in entries if stat.match.get("ipv4_src") == src_ip)

        # ---- switch bookkeeping ---------------------------------------------
        @set_ev_cls(ofp_event.EventOFPStateChange, [MAIN_DISPATCHER, DEAD_DISPATCHER])
        def _state_change_handler(self, ev):
            dp = ev.datapath
            if ev.state == MAIN_DISPATCHER and dp.id is not None:
                self.datapaths[dp.id] = dp
            elif ev.state == DEAD_DISPATCHER and dp.id in self.datapaths:
                del self.datapaths[dp.id]

        # ---- periodic requests ------------------------------------------------
        def _poll_loop(self):
            while True:
                hub.sleep(self.interval)
                self.round += 1
                self.round_time = time.time()
                for dp in list(self.datapaths.values()):
                    parser = dp.ofproto_parser
                    dp.send_msg(parser.OFPFlowStatsRequest(dp))
                    dp.send_msg(parser.OFPPortStatsRequest(dp, 0, dp.ofproto.OFPP_ANY))
                for callback in self._listeners:
                    try:
                        callback(self.round_time)
                    except Exception:  # a listener bug must not stop monitoring
                        self.logger.exception("Monitor: interval listener failed")

        # ---- replies -----------------------------------------------------------
        def _complete_reply(self, msg, buffers):
            """Collect a (possibly multipart) reply; return all parts once complete."""
            parts = buffers.setdefault(msg.datapath.id, [])
            parts.extend(msg.body)
            if msg.flags & msg.datapath.ofproto.OFPMPF_REPLY_MORE:
                return None
            return buffers.pop(msg.datapath.id)

        @set_ev_cls(ofp_event.EventOFPFlowStatsReply, MAIN_DISPATCHER)
        def _flow_stats_reply_handler(self, ev):
            entries = self._complete_reply(ev.msg, self._flow_parts)
            if entries is None:
                return
            dpid = ev.msg.datapath.id
            self.flow_entries[dpid] = entries
            active = [s for s in entries if s.priority != PRIORITY_TABLE_MISS]
            durations = [s.duration_sec + s.duration_nsec / 1e9 for s in active]
            self.flow_csv.write({
                "timestamp": "%.3f" % (self.round_time or time.time()),
                "round": self.round,
                "switch": switch_name(dpid),
                "active_flows": len(active),
                "packet_count": sum(s.packet_count for s in active),
                "byte_count": sum(s.byte_count for s in active),
                "avg_duration_s": "%.3f" % (sum(durations) / len(durations) if durations else 0),
                "max_duration_s": "%.3f" % (max(durations) if durations else 0),
            })

        @set_ev_cls(ofp_event.EventOFPPortStatsReply, MAIN_DISPATCHER)
        def _port_stats_reply_handler(self, ev):
            ports = self._complete_reply(ev.msg, self._port_parts)
            if ports is None:
                return
            dp = ev.msg.datapath
            for stat in sorted(ports, key=lambda s: s.port_no):
                if stat.port_no > dp.ofproto.OFPP_MAX:   # skip the internal LOCAL port
                    continue
                if stat.rx_bytes == COUNTER_UNAVAILABLE:  # e.g. port being removed
                    continue
                key = (dp.id, stat.port_no)
                prev_rx, prev_tx = self._last_port.get(key, (stat.rx_bytes, stat.tx_bytes))
                self._last_port[key] = (stat.rx_bytes, stat.tx_bytes)
                self.port_csv.write({
                    "timestamp": "%.3f" % (self.round_time or time.time()),
                    "round": self.round,
                    "switch": switch_name(dp.id),
                    "port": stat.port_no,
                    "rx_packets": stat.rx_packets,
                    "tx_packets": stat.tx_packets,
                    "rx_bytes": stat.rx_bytes,
                    "tx_bytes": stat.tx_bytes,
                    "rx_bytes_delta": max(0, stat.rx_bytes - prev_rx),
                    "tx_bytes_delta": max(0, stat.tx_bytes - prev_tx),
                    "rx_dropped": stat.rx_dropped,
                    "tx_dropped": stat.tx_dropped,
                })


# ==========================================================================
# Part 2 - Graph generation
# ==========================================================================
def read_csv(path):
    if not os.path.exists(path):
        return []
    with open(path, newline="") as f:
        return list(csv.DictReader(f))


def active_flow_series(flow_rows, t0):
    """switch -> (times, active flows); plus 'total' summed over the switches."""
    series, total = {}, {}
    for row in flow_rows:
        t = float(row["timestamp"]) - t0
        xs, ys = series.setdefault(row["switch"], ([], []))
        xs.append(t)
        ys.append(int(row["active_flows"]))
        total[t] = total.get(t, 0) + int(row["active_flows"])
    times = sorted(total)
    series["total"] = (times, [total[t] for t in times])
    return series


def traffic_volume_series(port_rows, t0):
    """switch -> (times, kB received per second during each interval)."""
    per_round = {}   # (switch, timestamp) -> bytes received in the interval
    for row in port_rows:
        key = (row["switch"], float(row["timestamp"]))
        per_round[key] = per_round.get(key, 0) + int(row["rx_bytes_delta"])
    series, last_time = {}, {}
    for (switch, ts) in sorted(per_round, key=lambda k: k[1]):
        prev = last_time.get(switch)
        last_time[switch] = ts
        if prev is None:            # first round has no previous counters
            continue
        xs, ys = series.setdefault(switch, ([], []))
        xs.append(ts - t0)
        ys.append(per_round[(switch, ts)] / 1000.0 / (ts - prev))
    return series


def event_markers(event_rows, t0):
    """(time, label) of security events; events less than 1 s apart share one marker."""
    labels = {"ALERT": "alert", "MITIGATION_INSTALLED": "DROP rule installed",
              "MITIGATION_EXPIRED": "source restored"}
    markers = []
    for row in event_rows:
        if row["event"] not in labels:
            continue
        t = float(row["timestamp"]) - t0
        if markers and t - markers[-1][0] < 1.0:
            markers[-1] = (markers[-1][0], markers[-1][1] + " + " + labels[row["event"]])
        else:
            markers.append((t, labels[row["event"]]))
    return markers


def plot_results(results_dir):
    flows = read_csv(os.path.join(results_dir, "flow_stats.csv"))
    ports = read_csv(os.path.join(results_dir, "port_stats.csv"))
    events = read_csv(os.path.join(results_dir, "security_events.csv"))
    if not flows or not ports:
        print("No monitoring data in %s" % results_dir)
        return []
    t0 = min(float(r["timestamp"]) for r in flows + ports)
    markers = event_markers(events, t0)
    charts = [
        ("active_flows", "Active OpenFlow flow entries over time",
         "Active flow entries (excluding table-miss)", active_flow_series(flows, t0)),
        ("traffic_volume", "Traffic volume over time",
         "Traffic received by switch (kB/s)", traffic_volume_series(ports, t0)),
    ]
    written = []
    for name, title, ylabel, series in charts:
        path = os.path.join(results_dir, name)
        written.append(draw_chart(path, title, "Time since monitoring started (s)",
                                  ylabel, series, markers))
    return written


def draw_chart(path, title, xlabel, ylabel, series, markers):
    try:
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
    except ImportError:
        return _draw_svg(path + ".svg", title, xlabel, ylabel, series, markers)

    fig, ax = plt.subplots(figsize=(8, 4.5))
    for label in sorted(series):
        xs, ys = series[label]
        ax.plot(xs, ys, marker=".", linewidth=2.2 if label == "total" else 1.2, label=label)
    for t, label in markers:
        ax.axvline(t, color="grey", linestyle="--", linewidth=0.8)
        ax.annotate(label, (t, 1), xycoords=("data", "axes fraction"), rotation=90,
                    va="top", ha="right", fontsize=8, color="dimgrey")
    ax.set_title(title)
    ax.set_xlabel(xlabel)
    ax.set_ylabel(ylabel)
    ax.grid(True, alpha=0.3)
    ax.legend()
    fig.tight_layout()
    fig.savefig(path + ".png", dpi=150)
    plt.close(fig)
    return path + ".png"


def _draw_svg(path, title, xlabel, ylabel, series, markers):
    """Minimal line chart in SVG (used only when matplotlib is not installed)."""
    width, height, left, right, top, bottom = 800, 450, 70, 110, 40, 55
    all_x = [x for xs, _ in series.values() for x in xs] or [0, 1]
    all_y = [y for _, ys in series.values() for y in ys] or [0, 1]
    x_max = max(all_x) or 1
    y_max = (max(all_y) or 1) * 1.1
    pw, ph = width - left - right, height - top - bottom

    def px(x):
        return left + pw * x / x_max

    def py(y):
        return top + ph - ph * y / y_max

    colours = ["#1f77b4", "#ff7f0e", "#2ca02c", "#d62728", "#9467bd"]
    out = ['<svg xmlns="http://www.w3.org/2000/svg" width="%d" height="%d" '
           'font-family="sans-serif" font-size="12">' % (width, height),
           '<rect width="100%" height="100%" fill="white"/>',
           '<text x="%d" y="22" text-anchor="middle" font-size="15">%s</text>' % (width / 2, title),
           '<line x1="%d" y1="%d" x2="%d" y2="%d" stroke="black"/>' % (left, top + ph, left + pw, top + ph),
           '<line x1="%d" y1="%d" x2="%d" y2="%d" stroke="black"/>' % (left, top, left, top + ph)]
    for i in range(6):   # axis ticks
        xv, yv = x_max * i / 5, y_max * i / 5
        out.append('<text x="%.1f" y="%d" text-anchor="middle">%.0f</text>' % (px(xv), top + ph + 16, xv))
        out.append('<text x="%d" y="%.1f" text-anchor="end">%.1f</text>' % (left - 6, py(yv) + 4, yv))
    out.append('<text x="%d" y="%d" text-anchor="middle">%s</text>' % (left + pw / 2, height - 12, xlabel))
    out.append('<text transform="translate(18,%d) rotate(-90)" text-anchor="middle">%s</text>'
               % (top + ph / 2, ylabel))
    for t, label in markers:
        out.append('<line x1="%.1f" y1="%d" x2="%.1f" y2="%d" stroke="grey" stroke-dasharray="4"/>'
                   % (px(t), top, px(t), top + ph))
        out.append('<text transform="translate(%.1f,%d) rotate(-90)" text-anchor="end" fill="dimgrey" '
                   'font-size="10">%s</text>' % (px(t) - 3, top + 4, label))
    for i, label in enumerate(sorted(series)):
        xs, ys = series[label]
        colour = colours[i % len(colours)]
        points = " ".join("%.1f,%.1f" % (px(x), py(y)) for x, y in zip(xs, ys))
        out.append('<polyline fill="none" stroke="%s" stroke-width="%s" points="%s"/>'
                   % (colour, "2.5" if label == "total" else "1.5", points))
        out.append('<text x="%d" y="%d" fill="%s">%s</text>' % (left + pw + 10, top + 15 + 18 * i, colour, label))
    out.append("</svg>")
    with open(path, "w") as f:
        f.write("\n".join(out))
    return path


def main():
    parser = argparse.ArgumentParser(description="NetGuardian monitoring graphs (Task 3).")
    sub = parser.add_subparsers(dest="command")
    plot = sub.add_parser("plot", help="draw the two monitoring graphs of a results directory")
    plot.add_argument("results_dir", nargs="?", default=OUTPUT_DIR)
    args = parser.parse_args()
    if args.command != "plot":
        parser.print_help()
        print("\nThe statistics collector itself runs inside Ryu: "
              "ryu-manager --ofp-tcp-listen-port 6633 controller.py")
        return
    for path in plot_results(args.results_dir):
        print("Graph written: %s" % path)


if __name__ == "__main__":
    main()
