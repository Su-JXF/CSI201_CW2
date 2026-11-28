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
from ryu.controller.handler import CONFIG_DISPATCHER, MAIN_DISPATCHER, set_ev_cls
from ryu.lib.packet import ether_types, ethernet, in_proto, ipv4, packet, tcp
from ryu.ofproto import ofproto_v1_3

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from netguardian_config import (COOKIE_FORWARDING, COOKIE_MITIGATION,  # noqa: E402
                                COOKIE_POLICY, COOKIE_TABLE_MISS, DENIED_PAIRS,
                                DETECTION_THRESHOLD, IDLE_TIMEOUT, IP_TO_HOST,
                                MITIGATION_TIMEOUT, MONITOR_INTERVAL, OUTPUT_DIR,
                                PRIORITY_FORWARDING, PRIORITY_MITIGATION,
                                PRIORITY_POLICY, PRIORITY_TABLE_MISS)
from monitoring import CsvLog, NetworkMonitor, switch_name  # noqa: E402

EVENT_FIELDS = ["timestamp", "event", "src_host", "src_ip", "dst_ips", "new_flows",
                "interval_s", "rate_fps", "threshold_fps", "active_flow_entries",
                "response_ms", "detail"]

# A five-tuple seen again within this time is the same flow (e.g. the same SYN
# reported by several switches on its path, or a retransmitted SYN).
FLOW_MEMORY = max(IDLE_TIMEOUT, 2 * MONITOR_INTERVAL)


class Mitigation:
    """State of one active mitigation (one detected source)."""

    def __init__(self, src_ip, dst_ips, detected_at):
        self.src_ip = src_ip
        self.dst_ips = dst_ips
        self.detected_at = detected_at
        self.waiting_barrier = set()   # dpids whose DROP rule is not yet confirmed
        self.installed = False
        self.active_rules = set()      # (dpid, dst_ip) DROP rules still in a flow table


class NetGuardianController(app_manager.RyuApp):
    OFP_VERSIONS = [ofproto_v1_3.OFP_VERSION]
    _CONTEXTS = {"monitor": NetworkMonitor}   # Task 3 statistics collector

    def __init__(self, *args, **kwargs):
        super(NetGuardianController, self).__init__(*args, **kwargs)
        self.mac_to_port = {}          # dpid -> {MAC address: port}
        self.denied_pairs = set(DENIED_PAIRS)

        # Intrusion detection state
        self.monitor = kwargs["monitor"]
        self.monitor.add_listener(self.evaluate_interval)
        self.flow_seen = {}            # five-tuple -> time it was last counted
        self.new_flows = {}            # source IP -> five-tuples first seen this interval
        self.last_evaluation = time.time()
        self.mitigations = {}          # source IP -> Mitigation
        self.barrier_xids = {}         # barrier xid -> source IP being mitigated
        self.event_log = CsvLog(os.path.join(OUTPUT_DIR, "security_events.csv"), EVENT_FIELDS)

        self.logger.info("NetGuardian: idle_timeout=%ds, monitoring interval=%.1fs, "
                         "threshold=%.1f new flows/s, mitigation timeout=%ds",
                         IDLE_TIMEOUT, MONITOR_INTERVAL, DETECTION_THRESHOLD, MITIGATION_TIMEOUT)

    # ======================================================================
    # Helpers
    # ======================================================================
    def add_flow(self, dp, priority, match, actions, cookie, idle_timeout=0,
                 hard_timeout=0, flags=0):
        """Install a flow entry. An empty action list means DROP."""
        ofp, parser = dp.ofproto, dp.ofproto_parser
        instructions = []
        if actions:
            instructions = [parser.OFPInstructionActions(ofp.OFPIT_APPLY_ACTIONS, actions)]
        dp.send_msg(parser.OFPFlowMod(datapath=dp, cookie=cookie, priority=priority,
                                      match=match, instructions=instructions,
                                      idle_timeout=idle_timeout, hard_timeout=hard_timeout,
                                      flags=flags))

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
            self.logger.info("MAC learned: %s  %s -> port %d", switch_name(dp.id), eth.src, in_port)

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
    # Task 4 - intrusion detection
    # ======================================================================
    def observe_tcp(self, ip, seg):
        """Count a new TCP flow. A connection attempt is a SYN without ACK;
        its five-tuple identifies the flow."""
        if not seg.has_flags(tcp.TCP_SYN) or seg.has_flags(tcp.TCP_ACK):
            return
        five_tuple = (ip.src, ip.dst, seg.src_port, seg.dst_port, "TCP")
        now = time.time()
        last = self.flow_seen.get(five_tuple)
        if last is not None and now - last < FLOW_MEMORY:
            return                          # already counted
        self.flow_seen[five_tuple] = now
        self.new_flows.setdefault(ip.src, []).append(five_tuple)

    def evaluate_interval(self, now):
        """Called by the monitor at the end of every monitoring interval."""
        interval = now - self.last_evaluation
        self.last_evaluation = now
        if interval <= 0:
            return
        new_flows, self.new_flows = self.new_flows, {}

        for src_ip, flows in sorted(new_flows.items()):
            rate = len(flows) / interval
            verdict = "ABOVE" if rate > DETECTION_THRESHOLD else "below"
            self.logger.info("IDS: %s (%s) %d new flows in %.2fs = %.1f flows/s, %s threshold %.1f",
                             IP_TO_HOST.get(src_ip, "?"), src_ip, len(flows), interval,
                             rate, verdict, DETECTION_THRESHOLD)
            if rate > DETECTION_THRESHOLD and src_ip not in self.mitigations:
                self.raise_alert(src_ip, flows, interval, rate)

        # forget five-tuples that are no longer recent
        self.flow_seen = {f: t for f, t in self.flow_seen.items() if now - t < FLOW_MEMORY}

    def raise_alert(self, src_ip, flows, interval, rate):
        detected_at = time.time()
        dst_ips = sorted({f[1] for f in flows})
        self.logger.warning("SECURITY ALERT: abnormal traffic from %s (%s): %.1f new flows/s > "
                            "threshold %.1f, targets %s", IP_TO_HOST.get(src_ip, "?"), src_ip,
                            rate, DETECTION_THRESHOLD, ",".join(dst_ips))
        self.log_event("ALERT", src_ip, timestamp=detected_at, dst_ips=" ".join(dst_ips),
                       new_flows=len(flows), interval_s="%.3f" % interval,
                       rate_fps="%.2f" % rate, threshold_fps="%.2f" % DETECTION_THRESHOLD,
                       active_flow_entries=self.monitor.active_flow_count(),
                       detail="%d active flow entries from source in last statistics"
                              % self.monitor.flow_entries_from(src_ip))
        self.mitigate(src_ip, dst_ips, detected_at)

    # ======================================================================
    # Task 4 - automatic mitigation and timeout-based recovery
    # ======================================================================
    def mitigate(self, src_ip, dst_ips, detected_at):
        """Install a high-priority DROP rule (source -> attacked host) on every
        switch, then a barrier request to learn when the rule is in place."""
        mitigation = Mitigation(src_ip, dst_ips, detected_at)
        self.mitigations[src_ip] = mitigation
        for dp in list(self.monitor.datapaths.values()):
            ofp, parser = dp.ofproto, dp.ofproto_parser
            for dst_ip in dst_ips:
                match = parser.OFPMatch(eth_type=ether_types.ETH_TYPE_IP,
                                        ipv4_src=src_ip, ipv4_dst=dst_ip)
                self.add_flow(dp, PRIORITY_MITIGATION, match, [], cookie=COOKIE_MITIGATION,
                              hard_timeout=MITIGATION_TIMEOUT, flags=ofp.OFPFF_SEND_FLOW_REM)
                mitigation.active_rules.add((dp.id, dst_ip))
            barrier = parser.OFPBarrierRequest(dp)
            dp.send_msg(barrier)            # send_msg assigns barrier.xid
            self.barrier_xids[barrier.xid] = src_ip
            mitigation.waiting_barrier.add(dp.id)

    @set_ev_cls(ofp_event.EventOFPBarrierReply, MAIN_DISPATCHER)
    def barrier_reply_handler(self, ev):
        """A barrier reply means the switch has processed the DROP rule."""
        src_ip = self.barrier_xids.pop(ev.msg.xid, None)
        mitigation = self.mitigations.get(src_ip)
        if mitigation is None:
            return
        mitigation.waiting_barrier.discard(ev.msg.datapath.id)
        if mitigation.waiting_barrier or mitigation.installed:
            return
        mitigation.installed = True
        response_ms = (time.time() - mitigation.detected_at) * 1000
        switches = sorted({switch_name(dpid) for dpid, _ in mitigation.active_rules})
        self.logger.warning("MITIGATION: DROP %s -> %s installed on %s (priority %d, hard_timeout %ds), "
                            "response %.1f ms", src_ip, ",".join(mitigation.dst_ips), ",".join(switches),
                            PRIORITY_MITIGATION, MITIGATION_TIMEOUT, response_ms)
        self.log_event("MITIGATION_INSTALLED", src_ip, dst_ips=" ".join(mitigation.dst_ips),
                       response_ms="%.2f" % response_ms,
                       detail="DROP priority=%d hard_timeout=%ds on %s"
                              % (PRIORITY_MITIGATION, MITIGATION_TIMEOUT, " ".join(switches)))

    @set_ev_cls(ofp_event.EventOFPFlowRemoved, MAIN_DISPATCHER)
    def flow_removed_handler(self, ev):
        """The DROP rule expired: once it is gone from every switch the source is restored."""
        msg = ev.msg
        if msg.cookie != COOKIE_MITIGATION:
            return
        src_ip, dst_ip = msg.match.get("ipv4_src"), msg.match.get("ipv4_dst")
        mitigation = self.mitigations.get(src_ip)
        if mitigation is None:
            return
        mitigation.active_rules.discard((msg.datapath.id, dst_ip))
        if mitigation.active_rules:
            return
        del self.mitigations[src_ip]
        self.logger.warning("RECOVERY: mitigation timeout (%ds) expired, %s (%s) restored",
                            MITIGATION_TIMEOUT, IP_TO_HOST.get(src_ip, "?"), src_ip)
        self.log_event("MITIGATION_EXPIRED", src_ip, dst_ips=" ".join(mitigation.dst_ips),
                       detail="DROP rules removed after hard_timeout=%ds; traffic restored"
                              % MITIGATION_TIMEOUT)
