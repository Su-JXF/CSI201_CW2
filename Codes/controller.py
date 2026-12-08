#!/usr/bin/env python3
"""
controller.py - NetGuardian SDN controller (Ryu, OpenFlow 1.3).

Task 2 - Layer-2 forwarding and Layer-3 policy enforcement
  * table-miss entry (priority 0, no timeout): unknown packets -> controller;
  * Layer-2 learning switch: every Packet_In teaches the switch's
    MAC-to-port table (eth_src -> in_port); a known eth_dst is forwarded on
    its port and a forwarding rule is installed with idle_timeout=5 s;
    an unknown eth_dst is flooded;
  * Table 2 policy: the Guest -> Enterprise Server pair (h6 -> h7) is denied
    by a permanent IPv4 DROP rule (priority 100) installed on every switch
    when it connects; Packet_In handling also checks the IPv4 header so a
    denied packet is never forwarded by the controller either.

Task 4 - Intrusion detection and automatic mitigation
  * a new TCP flow is identified by its five-tuple
    (source IP, destination IP, source port, destination port, protocol TCP);
    TCP forwarding rules match the full five-tuple, so the first packet (SYN)
    of every new TCP connection reaches the controller as a Packet_In;
  * at the end of every monitoring interval (driven by the statistics
    collection of monitoring.py) the new-flow rate of each source is
        rate = new flows in the interval / interval length   [new flows/s]
    and compared with the configurable threshold;
  * rate > threshold -> security alert (timestamp, source host/IP, rate,
    threshold) + DROP rule (priority 200, source -> attacked host) on every
    switch with a finite hard timeout; legitimate hosts are not affected;
  * when the DROP rule times out the switches report it (FLOW_REMOVED) and
    the source is logged as restored.
  * all security events are written to security_events.csv.

Run:  ryu-manager --ofp-tcp-listen-port 6633 controller.py
Settings (environment variables, see netguardian_config.py):
      NG_MONITOR_INTERVAL, NG_THRESHOLD, NG_MITIGATION_TIMEOUT, NG_OUTPUT_DIR
"""

import os
import sys
import time

from ryu.base import app_manager
from ryu.controller import ofp_event
from ryu.controller.handler import (CONFIG_DISPATCHER, DEAD_DISPATCHER,
                                    MAIN_DISPATCHER, set_ev_cls)
from ryu.lib.packet import ether_types, ethernet, in_proto, ipv4, packet, tcp
from ryu.ofproto import ofproto_v1_3

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from netguardian_config import (COOKIE_FORWARDING, COOKIE_MITIGATION,  # noqa: E402
                                COOKIE_POLICY, COOKIE_TABLE_MISS, DENIED_PAIRS,
                                DETECTION_THRESHOLD, IDLE_TIMEOUT, IP_TO_HOST,
                                MITIGATION_TIMEOUT, MONITOR_INTERVAL, OUTPUT_DIR,
                                PRIORITY_FORWARDING, PRIORITY_MITIGATION,
                                PRIORITY_POLICY, PRIORITY_TABLE_MISS, SWITCHES)
from monitoring import CsvLog, NetworkMonitor, switch_name  # noqa: E402

EVENT_FIELDS = ["timestamp", "event", "src_host", "src_ip", "dst_ips", "new_flows",
                "interval_s", "rate_fps", "threshold_fps", "active_flow_entries",
                "response_ms", "detail"]

# Short grace window (monotonic seconds) so a single SYN traversing s1-s2-s3
# across an interval boundary is not counted in two consecutive intervals.
# Within an interval, new TCP five-tuples are deduplicated in self.new_flows
# and cross-checked against the same round's OpenFlow flow-table snapshot.
SYN_BOUNDARY_DEDUP = 0.5


class Mitigation:
    """State of one active mitigation (one detected source)."""

    def __init__(self, src_ip, dst_ips, detected_at, detected_mono):
        self.src_ip = src_ip
        self.dst_ips = dst_ips
        self.detected_at = detected_at
        self.detected_mono = detected_mono
        self.waiting_barrier = set()   # dpids whose DROP rule is not yet confirmed
        self.failed_dpids = set()      # dpids that reported an OFPErrorMsg for DROP
        self.installed = False
        self.active_rules = set()      # (dpid, dst_ip) DROP rules still in a flow table
        self.removal_reasons = set()   # OFPRR_* reasons observed on FLOW_REMOVED


class NetGuardianController(app_manager.RyuApp):
    OFP_VERSIONS = [ofproto_v1_3.OFP_VERSION]
    _CONTEXTS = {"monitor": NetworkMonitor}   # Task 3 statistics collector

    def __init__(self, *args, **kwargs):
        super(NetGuardianController, self).__init__(*args, **kwargs)
        self.mac_to_port = {}          # dpid -> {MAC address: port}
        self.denied_pairs = set(DENIED_PAIRS)

        # Intrusion detection state (uses time.monotonic() for elapsed intervals)
        self.monitor = kwargs["monitor"]
        self.monitor.add_listener(self.evaluate_interval, on_start=self.freeze_interval)
        self.recent_syns = {}          # five-tuple -> monotonic time last observed
        self.new_flows = {}            # source IP -> set of five-tuples in current interval
        self._frozen_rounds = {}       # round_id -> (interval_s, {src_ip: set(five-tuples)})
        self.last_eval_mono = time.monotonic()
        self.mitigations = {}          # source IP -> Mitigation
        self.barrier_xids = {}         # (dpid, barrier_xid) -> source IP
        self.mitigation_flow_xids = {} # (dpid, flowmod_xid) -> (source IP, dst_ip)
        self.event_log = CsvLog(os.path.join(OUTPUT_DIR, "security_events.csv"), EVENT_FIELDS)

        self.logger.info("NetGuardian: idle_timeout=%ds, monitoring interval=%.1fs, "
                         "threshold=%.1f new flows/s, mitigation timeout=%ds",
                         IDLE_TIMEOUT, MONITOR_INTERVAL, DETECTION_THRESHOLD, MITIGATION_TIMEOUT)

    # ======================================================================
    # Helpers
    # ======================================================================
    def add_flow(self, dp, priority, match, actions, cookie, idle_timeout=0,
                 hard_timeout=0, flags=0, track_table=None, track_value=None):
        """Install a flow entry. An empty action list means DROP."""
        ofp, parser = dp.ofproto, dp.ofproto_parser
        instructions = []
        if actions:
            instructions = [parser.OFPInstructionActions(ofp.OFPIT_APPLY_ACTIONS, actions)]
        mod = parser.OFPFlowMod(datapath=dp, cookie=cookie, priority=priority,
                                match=match, instructions=instructions,
                                idle_timeout=idle_timeout, hard_timeout=hard_timeout,
                                flags=flags)
        if track_table is not None:
            dp.set_xid(mod)
            track_table[(dp.id, mod.xid)] = track_value
        dp.send_msg(mod)
        return mod

    def log_event(self, event, src_ip, **fields):
        row = {"timestamp": "%.3f" % fields.pop("timestamp", time.time()),
               "event": event, "src_host": IP_TO_HOST.get(src_ip, "unknown"),
               "src_ip": src_ip}
        row.update(fields)
        self.event_log.write(row)

    # ======================================================================
    # Task 2 - switch set-up: table-miss entry and Table 2 policy
    # ======================================================================
    @set_ev_cls(ofp_event.EventOFPSwitchFeatures, CONFIG_DISPATCHER)
    def switch_features_handler(self, ev):
        dp = ev.msg.datapath
        ofp, parser = dp.ofproto, dp.ofproto_parser
        self.mac_to_port.setdefault(dp.id, {})

        # Table-miss: match everything, send the whole packet to the controller.
        # It never times out.
        self.add_flow(dp, PRIORITY_TABLE_MISS, parser.OFPMatch(),
                      [parser.OFPActionOutput(ofp.OFPP_CONTROLLER, ofp.OFPCML_NO_BUFFER)],
                      cookie=COOKIE_TABLE_MISS)

        # Table 2: Guest (h6) -> Enterprise Server (h7) is denied for all IPv4 traffic.
        for src_ip, dst_ip in sorted(self.denied_pairs):
            match = parser.OFPMatch(eth_type=ether_types.ETH_TYPE_IP,
                                    ipv4_src=src_ip, ipv4_dst=dst_ip)
            self.add_flow(dp, PRIORITY_POLICY, match, [], cookie=COOKIE_POLICY)
            self.logger.info("POLICY: %s DROP %s (%s) -> %s (%s)", switch_name(dp.id),
                             src_ip, IP_TO_HOST.get(src_ip), dst_ip, IP_TO_HOST.get(dst_ip))
        self.logger.info("Switch %s connected (OpenFlow 1.3), table-miss installed",
                         switch_name(dp.id))

    # ======================================================================
    # Task 2 - Packet_In: MAC learning, IPv4 inspection, forwarding
    # ======================================================================
    @set_ev_cls(ofp_event.EventOFPPacketIn, MAIN_DISPATCHER)
    def packet_in_handler(self, ev):
        msg = ev.msg
        dp = msg.datapath
        ofp, parser = dp.ofproto, dp.ofproto_parser
        in_port = msg.match["in_port"]

        pkt = packet.Packet(msg.data)
        eth = pkt.get_protocol(ethernet.ethernet)
        if eth is None or eth.ethertype == ether_types.ETH_TYPE_LLDP:
            return

        # 1) Layer-2 learning: the source MAC is reachable through in_port.
        table = self.mac_to_port.setdefault(dp.id, {})
        if table.get(eth.src) != in_port:
            table[eth.src] = in_port
            self.logger.info("MAC learned: %s  src=%s dst=%s -> port %d",
                             switch_name(dp.id), eth.src, eth.dst, in_port)

        # 2) Layer-3 inspection of IPv4 packets.
        ip = pkt.get_protocol(ipv4.ipv4)
        seg = pkt.get_protocol(tcp.tcp)
        if ip is not None:
            if (ip.src, ip.dst) in self.denied_pairs:
                self.logger.info("POLICY: blocked %s -> %s on %s", ip.src, ip.dst, switch_name(dp.id))
                return
            mitigation = self.mitigations.get(ip.src)
            if mitigation is not None and ip.dst in mitigation.dst_ips:
                return                      # source is under mitigation
            if seg is not None:
                self.observe_tcp(ip, seg)

        # 3) Forwarding: known destination -> its port + flow rule; else flood.
        out_port = table.get(eth.dst, ofp.OFPP_FLOOD)
        actions = [parser.OFPActionOutput(out_port)]
        if out_port != ofp.OFPP_FLOOD:
            match = self.forwarding_match(parser, in_port, eth, ip, seg)
            self.add_flow(dp, PRIORITY_FORWARDING, match, actions,
                          cookie=COOKIE_FORWARDING, idle_timeout=IDLE_TIMEOUT)
        dp.send_msg(parser.OFPPacketOut(datapath=dp, buffer_id=ofp.OFP_NO_BUFFER,
                                        in_port=in_port, actions=actions, data=msg.data))

    @staticmethod
    def forwarding_match(parser, in_port, eth, ip, seg):
        """Match fields of a forwarding rule.
        TCP   : the five-tuple, so each new TCP connection is a new flow entry
                and its first packet is reported to the controller (Task 4);
        IPv4  : source/destination IP and IP protocol (e.g. ICMP);
        other : in_port + Ethernet source/destination/type (e.g. ARP)."""
        if seg is not None:
            return parser.OFPMatch(eth_type=ether_types.ETH_TYPE_IP, ip_proto=in_proto.IPPROTO_TCP,
                                   ipv4_src=ip.src, ipv4_dst=ip.dst,
                                   tcp_src=seg.src_port, tcp_dst=seg.dst_port)
        if ip is not None:
            return parser.OFPMatch(eth_type=ether_types.ETH_TYPE_IP, ip_proto=ip.proto,
                                   ipv4_src=ip.src, ipv4_dst=ip.dst)
        return parser.OFPMatch(in_port=in_port, eth_type=eth.ethertype,
                               eth_src=eth.src, eth_dst=eth.dst)

    # ======================================================================
    # Task 4 - intrusion detection (Packet_In + same-round OpenFlow stats)
    # ======================================================================
    def observe_tcp(self, ip, seg):
        """Record a new TCP SYN (without ACK) observed during the current interval."""
        if not seg.has_flags(tcp.TCP_SYN) or seg.has_flags(tcp.TCP_ACK):
            return
        five_tuple = (ip.src, ip.dst, seg.src_port, seg.dst_port, in_proto.IPPROTO_TCP)
        now_mono = time.monotonic()
        bucket = self.new_flows.setdefault(ip.src, set())
        if five_tuple in bucket:
            return                          # already counted in this interval
        last = self.recent_syns.get(five_tuple)
        if last is not None and now_mono - last < SYN_BOUNDARY_DEDUP:
            return                          # same SYN traversing another switch across boundary
        self.recent_syns[five_tuple] = now_mono
        bucket.add(five_tuple)

    def freeze_interval(self, round_id, _round_time, round_mono):
        """Freeze the Packet_In window at the exact moment round `round_id` polls switches."""
        interval = round_mono - self.last_eval_mono
        self.last_eval_mono = round_mono
        frozen, self.new_flows = self.new_flows, {}
        self._frozen_rounds[round_id] = (interval, frozen)
        self.recent_syns = {f: t for f, t in self.recent_syns.items()
                            if round_mono - t < SYN_BOUNDARY_DEDUP}

    @staticmethod
    def _extract_tcp_flow_stats(flow_snapshot, interval):
        """Partition active TCP forwarding entries from the same round's OpenFlow
        flow statistics into pre-existing flows (duration > interval) and
        current-round installed flows (duration <= interval)."""
        pre_existing = set()
        recent_installed = set()
        cutoff = interval + 0.25
        for entries in flow_snapshot.values():
            for stat in entries:
                if stat.cookie != COOKIE_FORWARDING:
                    continue
                match = stat.match
                if match.get("ip_proto") != in_proto.IPPROTO_TCP:
                    continue
                src_ip = match.get("ipv4_src")
                dst_ip = match.get("ipv4_dst")
                tcp_src = match.get("tcp_src")
                tcp_dst = match.get("tcp_dst")
                if None in (src_ip, dst_ip, tcp_src, tcp_dst):
                    continue
                five_tuple = (src_ip, dst_ip, tcp_src, tcp_dst, in_proto.IPPROTO_TCP)
                duration = stat.duration_sec + stat.duration_nsec / 1e9
                if duration > cutoff:
                    pre_existing.add(five_tuple)
                else:
                    recent_installed.add(five_tuple)
        return pre_existing, recent_installed

    def evaluate_interval(self, round_id, _round_time, _round_mono, flow_snapshot):
        """Evaluate new-flow rates using both the frozen Packet_In SYN window and
        the same round's OpenFlow flow-statistics snapshot."""
        frozen = self._frozen_rounds.pop(round_id, None)
        if frozen is None:
            return
        interval, packet_in_flows = frozen
        if interval <= 0:
            return

        missing = set(SWITCHES) - {switch_name(dpid) for dpid in flow_snapshot}
        if missing:
            self.logger.warning("IDS skipped round %d: missing flow statistics from %s",
                                round_id, ", ".join(sorted(missing)))
            return

        pre_existing, recent_installed = self._extract_tcp_flow_stats(flow_snapshot, interval)
        total_active = self.monitor.active_flow_count(flow_snapshot)

        # Only evaluate sources that actually initiated TCP SYN attempts (so server
        # SYN-ACK return rules installed for h7 -> h8 are never misclassified as
        # new-flow creation by h7). Use the same-round OpenFlow snapshot to exclude
        # five-tuples already present in switch flow tables before this interval,
        # while retaining Packet_In-only SYN attempts that have not produced rules.
        for src_ip, pkt_tuples in sorted(packet_in_flows.items()):
            confirmed_new = pkt_tuples - pre_existing
            if not confirmed_new:
                continue
            table_confirmed = len(confirmed_new & recent_installed)
            rate = len(confirmed_new) / interval
            src_entries = self.monitor.flow_entries_from(src_ip, flow_snapshot)
            verdict = "ABOVE" if rate > DETECTION_THRESHOLD else "below"
            self.logger.info("IDS (round %d): %s (%s) %d new flows in %.2fs = %.1f flows/s "
                             "(%d in flow table, %d active entries from source), %s threshold %.1f",
                             round_id, IP_TO_HOST.get(src_ip, "?"), src_ip, len(confirmed_new),
                             interval, rate, table_confirmed, src_entries, verdict, DETECTION_THRESHOLD)
            if rate > DETECTION_THRESHOLD and src_ip not in self.mitigations:
                self.raise_alert(src_ip, sorted(confirmed_new), interval, rate,
                                 total_active, src_entries, table_confirmed)

    def raise_alert(self, src_ip, flows, interval, rate, total_active, src_entries, table_confirmed):
        detected_at = time.time()
        detected_mono = time.monotonic()
        dst_ips = sorted({f[1] for f in flows})
        self.logger.warning("SECURITY ALERT: abnormal traffic from %s (%s): %.1f new flows/s > "
                            "threshold %.1f, targets %s", IP_TO_HOST.get(src_ip, "?"), src_ip,
                            rate, DETECTION_THRESHOLD, ",".join(dst_ips))
        self.log_event("ALERT", src_ip, timestamp=detected_at, dst_ips=" ".join(dst_ips),
                       new_flows=len(flows), interval_s="%.3f" % interval,
                       rate_fps="%.2f" % rate, threshold_fps="%.2f" % DETECTION_THRESHOLD,
                       active_flow_entries=total_active,
                       detail="%d/%d new flows in flow table; %d active entries from source in same-round stats"
                              % (table_confirmed, len(flows), src_entries))
        self.mitigate(src_ip, dst_ips, detected_at, detected_mono)

    # ======================================================================
    # Task 4 - automatic mitigation and timeout-based recovery
    # ======================================================================
    def mitigate(self, src_ip, dst_ips, detected_at, detected_mono):
        """Install a high-priority DROP rule (source -> attacked host) on every
        switch, then a barrier request to learn when the rule is in place."""
        datapaths = list(self.monitor.datapaths.values())
        if not datapaths:
            self.logger.warning("MITIGATION: no connected switches for %s", src_ip)
            return
        mitigation = Mitigation(src_ip, dst_ips, detected_at, detected_mono)
        self.mitigations[src_ip] = mitigation
        for dp in datapaths:
            ofp, parser = dp.ofproto, dp.ofproto_parser
            for dst_ip in dst_ips:
                match = parser.OFPMatch(eth_type=ether_types.ETH_TYPE_IP,
                                        ipv4_src=src_ip, ipv4_dst=dst_ip)
                self.add_flow(dp, PRIORITY_MITIGATION, match, [], cookie=COOKIE_MITIGATION,
                              hard_timeout=MITIGATION_TIMEOUT, flags=ofp.OFPFF_SEND_FLOW_REM,
                              track_table=self.mitigation_flow_xids, track_value=(src_ip, dst_ip))
                mitigation.active_rules.add((dp.id, dst_ip))
            barrier = parser.OFPBarrierRequest(dp)
            dp.set_xid(barrier)
            self.barrier_xids[(dp.id, barrier.xid)] = src_ip
            mitigation.waiting_barrier.add(dp.id)
            dp.send_msg(barrier)

    @set_ev_cls(ofp_event.EventOFPErrorMsg, MAIN_DISPATCHER)
    def error_msg_handler(self, ev):
        """Log switch OpenFlow errors (e.g. OFPFMFC_TABLE_FULL) and detect failed DROP rules."""
        msg = ev.msg
        dp = msg.datapath
        ofp = dp.ofproto
        table_full = (msg.type == ofp.OFPET_FLOW_MOD_FAILED and
                      msg.code == ofp.OFPFMFC_TABLE_FULL)
        self.logger.error("OFPErrorMsg on %s: type=0x%x code=0x%x xid=%d%s",
                          switch_name(dp.id), msg.type, msg.code, msg.xid,
                          " (OFPFMFC_TABLE_FULL)" if table_full else "")
        tracked = self.mitigation_flow_xids.pop((dp.id, msg.xid), None)
        if tracked is not None:
            src_ip, dst_ip = tracked
            mitigation = self.mitigations.get(src_ip)
            if mitigation is not None:
                mitigation.failed_dpids.add(dp.id)
                mitigation.active_rules.discard((dp.id, dst_ip))

    def _finish_barrier_check(self, mitigation):
        if mitigation.waiting_barrier or mitigation.installed:
            return
        # Clear remaining tracked FlowMod XIDs for this source once all barriers returned.
        for key, (sip, _dip) in list(self.mitigation_flow_xids.items()):
            if sip == mitigation.src_ip:
                self.mitigation_flow_xids.pop(key, None)

        response_ms = (time.monotonic() - mitigation.detected_mono) * 1000.0
        if mitigation.failed_dpids or not mitigation.active_rules:
            failed = sorted(switch_name(d) for d in mitigation.failed_dpids)
            self.logger.error("MITIGATION FAILED for %s -> %s on %s",
                              mitigation.src_ip, ",".join(mitigation.dst_ips), ",".join(failed))
            self.log_event("MITIGATION_FAILED", mitigation.src_ip,
                           dst_ips=" ".join(mitigation.dst_ips),
                           response_ms="%.2f" % response_ms,
                           detail="DROP installation failed on %s" % (" ".join(failed) or "all"))
            if not mitigation.active_rules:
                self.mitigations.pop(mitigation.src_ip, None)
            return

        mitigation.installed = True
        switches = sorted({switch_name(dpid) for dpid, _ in mitigation.active_rules})
        self.logger.warning("MITIGATION: DROP %s -> %s installed on %s (priority %d, hard_timeout %ds), "
                            "response %.1f ms", mitigation.src_ip, ",".join(mitigation.dst_ips),
                            ",".join(switches), PRIORITY_MITIGATION, MITIGATION_TIMEOUT, response_ms)
        self.log_event("MITIGATION_INSTALLED", mitigation.src_ip, dst_ips=" ".join(mitigation.dst_ips),
                       response_ms="%.2f" % response_ms,
                       detail="DROP priority=%d hard_timeout=%ds on %s"
                              % (PRIORITY_MITIGATION, MITIGATION_TIMEOUT, " ".join(switches)))

    @set_ev_cls(ofp_event.EventOFPBarrierReply, MAIN_DISPATCHER)
    def barrier_reply_handler(self, ev):
        """A barrier reply means the switch has processed prior FlowMod requests."""
        dpid = ev.msg.datapath.id
        src_ip = self.barrier_xids.pop((dpid, ev.msg.xid), None)
        mitigation = self.mitigations.get(src_ip)
        if mitigation is None:
            return
        mitigation.waiting_barrier.discard(dpid)
        self._finish_barrier_check(mitigation)

    @set_ev_cls(ofp_event.EventOFPStateChange, DEAD_DISPATCHER)
    def datapath_dead_handler(self, ev):
        """Clean up pending mitigation state if a switch disconnects."""
        dpid = ev.datapath.id
        if dpid is None:
            return
        for key in [k for k in self.barrier_xids if k[0] == dpid]:
            self.barrier_xids.pop(key, None)
        for key in [k for k in self.mitigation_flow_xids if k[0] == dpid]:
            self.mitigation_flow_xids.pop(key, None)
        for src_ip, mitigation in list(self.mitigations.items()):
            if not mitigation.installed and (dpid in mitigation.waiting_barrier or
                    any(rule[0] == dpid for rule in mitigation.active_rules)):
                mitigation.failed_dpids.add(dpid)
            mitigation.waiting_barrier.discard(dpid)
            mitigation.active_rules = {r for r in mitigation.active_rules if r[0] != dpid}
            if not mitigation.installed and not mitigation.waiting_barrier:
                self._finish_barrier_check(mitigation)
            elif mitigation.installed and not mitigation.active_rules:
                self.mitigations.pop(src_ip, None)

    @set_ev_cls(ofp_event.EventOFPFlowRemoved, MAIN_DISPATCHER)
    def flow_removed_handler(self, ev):
        """The DROP rule was removed: distinguish hard_timeout expiry from other removals."""
        msg = ev.msg
        if msg.cookie != COOKIE_MITIGATION:
            return
        ofp = msg.datapath.ofproto
        src_ip, dst_ip = msg.match.get("ipv4_src"), msg.match.get("ipv4_dst")
        mitigation = self.mitigations.get(src_ip)
        if mitigation is None:
            return
        mitigation.removal_reasons.add(msg.reason)
        mitigation.active_rules.discard((msg.datapath.id, dst_ip))
        if mitigation.active_rules:
            return
        del self.mitigations[src_ip]
        if (mitigation.installed and not mitigation.failed_dpids and
                mitigation.removal_reasons == {ofp.OFPRR_HARD_TIMEOUT}):
            self.logger.warning("RECOVERY: mitigation hard_timeout (%ds) expired, %s (%s) restored",
                                MITIGATION_TIMEOUT, IP_TO_HOST.get(src_ip, "?"), src_ip)
            self.log_event("MITIGATION_EXPIRED", src_ip, dst_ips=" ".join(mitigation.dst_ips),
                           detail="DROP rules expired (OFPRR_HARD_TIMEOUT=%ds); traffic restored"
                                  % MITIGATION_TIMEOUT)
        else:
            reasons = ",".join(str(r) for r in sorted(mitigation.removal_reasons))
            self.logger.warning("MITIGATION REMOVED (reason=%s): %s (%s)",
                                reasons, IP_TO_HOST.get(src_ip, "?"), src_ip)
            self.log_event("MITIGATION_REMOVED", src_ip, dst_ips=" ".join(mitigation.dst_ips),
                           detail="DROP rules removed with OpenFlow reason=%s" % reasons)
