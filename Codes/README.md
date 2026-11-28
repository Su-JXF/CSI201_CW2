# NetGuardian – Enterprise SDN Management Platform (CSI201 Coursework II)

## Files

| File | Task | Purpose |
|---|---|---|
| `topology.py` | 1 | Mininet deployment of Fig. 1: remote Ryu controller c0, OpenFlow 1.3 switches s1–s3, hosts h1–h8 with the Table 1 IP/MAC addresses |
| `controller.py` | 2, 4 | Ryu controller: L2 MAC learning, Packet_In handling, flow rules (idle_timeout 5 s), Table 2 policy, five-tuple new-flow counting, intrusion detection, automatic DROP mitigation and timeout-based recovery |
| `traffic_generator.py` | 3 | ICMP traffic, normal TCP traffic, controlled high-rate TCP traffic (h8), TCP service for h7 |
| `monitoring.py` | 3 | Periodic OpenFlow flow/port statistics → CSV (runs inside the controller); `plot` command draws the two graphs |
| `experiment.py` | 5 | Integration: functional demonstration once + 5 independent evaluation runs with the Table 3 metrics |
| `netguardian_config.py` | all | Additional file: shared configuration (Table 1, Fig. 1 links, Table 2, priorities, thresholds) so every module uses the same values |

## Environment

Module-provided Ubuntu VM (tested versions: Ubuntu 20.04, Python 3.8, Ryu 4.34, Mininet 2.2.2, Open vSwitch 2.13).
No extra packages are needed. Graphs are PNG if `matplotlib` is installed, otherwise SVG (standard library only).

Fig. 1 places the controller at `127.0.0.1:6633`, so Ryu is always started with `--ofp-tcp-listen-port 6633`.

## Run everything (Task 5)

```bash
cd Codes
sudo python3 experiment.py               # demonstration + 5 runs (about 7 minutes)
sudo python3 experiment.py --demo-only   # functional demonstration only
sudo python3 experiment.py --runs-only   # 5 evaluation runs only
```

`experiment.py` starts and stops Ryu and Mininet itself (do not start them separately). Results:

```
results/demo/                 verification.txt (PASS/FAIL per requirement), controller.log,
                              evidence_flow_tables.txt, evidence_pings.txt, flow_stats.csv,
                              port_stats.csv, security_events.csv, active_flows.png, traffic_volume.png
results/run_1 ... run_5/      the same files for each evaluation run
results/performance_results.csv / .md   four metrics per run + average + standard deviation
```

Options: `--threshold`, `--interval`, `--mitigation-timeout`, `--attack-rate`, `--low-rate`, `--attack-duration`, `--runs` (see `-h`).

## Run step by step (for screenshots)

Terminal 1 – controller (Task 1 may use the basic learning switch instead: `ryu.app.simple_switch_13`):
```bash
cd Codes
ryu-manager --ofp-tcp-listen-port 6633 controller.py
```
Terminal 2 – network:
```bash
cd Codes
sudo python3 topology.py
mininet> nodes
mininet> net
mininet> dump
mininet> pingall
```
Terminal 3 – OpenFlow evidence:
```bash
sudo ovs-vsctl get bridge s1 protocols          # ["OpenFlow13"]
sudo ovs-vsctl get-controller s1                # tcp:127.0.0.1:6633
sudo ovs-vsctl show                             # is_connected: true
sudo ovs-ofctl -O OpenFlow13 dump-flows s3      # table-miss, policy DROP, forwarding rules
```
Task 2/3/4 in the Mininet CLI (host names are replaced by their IP addresses):
```bash
mininet> h1 ping -c 3 h7                        # allowed
mininet> h6 ping -c 3 h7                        # blocked (Table 2)
mininet> h6 ping -c 3 h1                        # allowed
mininet> h7 python3 traffic_generator.py server --port 5001 &
mininet> h1 python3 traffic_generator.py icmp  --dst h5 --rate 5   --duration 10
mininet> h3 python3 traffic_generator.py tcp   --dst h7 --port 5001 --rate 20  --duration 10
mininet> h8 python3 traffic_generator.py flood --dst h7 --port 5001 --rate 2   --duration 10   # no alert
mininet> h8 python3 traffic_generator.py flood --dst h7 --port 5001 --rate 50  --duration 10   # alert + DROP
```
Graphs from the CSV files: `python3 monitoring.py plot results`

## Design summary

**Flow table (every switch)**

| Priority | Cookie | Rule | Timeout |
|---|---|---|---|
| 200 | 0x3 | Mitigation: `ipv4_src=<attacker>, ipv4_dst=<attacked host>` → DROP | hard 30 s, FLOW_REMOVED |
| 100 | 0x2 | Policy (Table 2): `ipv4_src=10.0.3.31 (h6), ipv4_dst=10.0.3.40 (h7)` → DROP | none |
| 10 | 0x1 | Forwarding, installed from Packet_In → output port | idle 5 s |
| 0 | 0x0 | Table-miss → CONTROLLER | none |

**Forwarding rule match fields.** TCP: the five-tuple (src IP, dst IP, src port, dst port, TCP). Other IPv4 (ICMP): src/dst IP + protocol. Non-IP (ARP): in_port + Ethernet src/dst/type.
Because TCP rules match the full five-tuple, the first packet (SYN) of every new TCP connection reaches the controller as a Packet_In.

**Intrusion detection.** A new flow is a TCP SYN (without ACK) whose five-tuple was not seen recently (the same SYN reported by several switches counts once).
At the end of each monitoring interval (one round of flow/port statistics, default 2 s):
`rate = new flows of the source in the interval / interval length` (new flows/s), compared with the threshold (default 10 new flows/s).
`rate > threshold` → security alert (timestamp, source host/IP, rate, threshold) in the controller log and `security_events.csv`.

**Mitigation and recovery.** The DROP rule is sent to every switch, followed by an OpenFlow barrier request; when every switch has answered, the rule is in place and the mitigation response time is logged.
Only the attacker → attacked host traffic is dropped, so other hosts still reach h7. The rule has a hard timeout; when the switches report its removal (FLOW_REMOVED), the source is logged as restored.

**Parameters (`netguardian_config.py`, or environment variables `NG_MONITOR_INTERVAL`, `NG_THRESHOLD`, `NG_MITIGATION_TIMEOUT`, `NG_OUTPUT_DIR`).**
Normal clients open about one connection at a time (< 1 new flow/s); the low-rate h8 test uses 2 new flows/s and the high-rate test 50 new flows/s.
A threshold of 10 new flows/s lies well between them. A 2 s interval smooths short bursts while keeping detection time around 1–2 intervals.

**Metrics (`experiment.py`).** Average RTT: 20 pings h1 → h7 after a 2-ping warm-up, with normal TCP traffic h3 → h7 running.
Active flows: highest total of non-table-miss entries on s1–s3 in one monitoring interval.
Detection time: first SYN of the h8 traffic → ALERT timestamp. Mitigation response time: ALERT → DROP rule confirmed by every switch (barrier reply).
