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

Verified environment: module-provided Ubuntu VM (Ubuntu 20.04.4 LTS, Python 3.8.10, Ryu 4.34, Open vSwitch 2.13.8, Mininet 2.3.1b4; SVG fallback without extra third-party packages). Task 1 baseline (`ryu.app.simple_switch_13`, 0% pingall loss) and `experiment.py` (26/26 functional checks + 5/5 valid evaluation runs) passed end-to-end.
No extra packages are needed. Graphs are PNG if `matplotlib` is installed, otherwise SVG (standard library only).

Fig. 1 places the controller at `127.0.0.1:6633`, so Ryu is always started with `--ofp-tcp-listen-port 6633`.

## Run everything (Task 5)

```bash
cd Codes
sudo python3 experiment.py               # demonstration + 5 runs
sudo python3 experiment.py --demo-only   # functional demonstration only
sudo python3 experiment.py --runs-only   # 5 evaluation runs only
```

`experiment.py` starts and stops Ryu and Mininet itself (do not start them separately).
Each execution writes to its own folder named after the start time, `results/<MMDD-HHMM>/`
(e.g. `results/1209-1530/`; seconds are added if that folder already exists), so earlier results are never overwritten:

```
results/<MMDD-HHMM>/demo/            verification.txt (PASS/FAIL per requirement), controller.log,
                                     evidence_flow_tables.txt, evidence_pings.txt, flow_stats.csv,
                                     port_stats.csv, security_events.csv, active_flows.png, traffic_volume.png
results/<MMDD-HHMM>/run_1 ... run_5/ the same files for each evaluation run
results/<MMDD-HHMM>/performance_results.csv / .md   four metrics per run + average + standard deviation
```

Options: `--out` (choose the folder yourself), `--threshold`, `--interval`, `--mitigation-timeout`, `--attack-rate`, `--low-rate`, `--attack-duration`, `--runs` (see `-h`).

## Run step by step (for screenshots)

### Task 1 – Baseline deployment and full connectivity (basic learning switch)

Terminal 1 – basic Ryu OpenFlow 1.3 learning switch (no Table 2 deny policy yet):
```bash
ryu-manager --ofp-tcp-listen-port 6633 ryu.app.simple_switch_13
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
Terminal 3 – OpenFlow evidence for **every switch (s1, s2, s3)**:
```bash
for sw in s1 s2 s3; do
  echo "=== $sw ==="
  sudo ovs-vsctl get bridge $sw protocols          # ["OpenFlow13"]
  sudo ovs-vsctl get-controller $sw                # tcp:127.0.0.1:6633
  sudo ovs-ofctl -O OpenFlow13 dump-flows $sw      # table-miss + learned forwarding rules
done
sudo ovs-vsctl show                                # is_connected: true
```

### Tasks 2–4 – NetGuardian controller (policy, monitoring, IDS, mitigation, recovery)

Terminal 1 – NetGuardian controller:
```bash
cd Codes
ryu-manager --ofp-tcp-listen-port 6633 controller.py
```
Terminal 2 – network & Mininet CLI tests (host names are replaced by their IP addresses):
```bash
cd Codes
sudo python3 topology.py
mininet> h1 ping -c 3 h7                        # allowed
mininet> h6 ping -c 3 h7                        # blocked (Table 2)
mininet> h6 ping -c 3 h1                        # allowed
mininet> h7 python3 traffic_generator.py server --port 5001 &
mininet> h1 python3 traffic_generator.py icmp  --dst h5 --rate 5   --duration 10
mininet> h3 python3 traffic_generator.py tcp   --dst h7 --port 5001 --rate 20  --duration 10
mininet> h8 python3 traffic_generator.py flood --dst h7 --port 5001 --rate 2   --duration 10   # no alert
mininet> h8 python3 traffic_generator.py flood --dst h7 --port 5001 --rate 50  --duration 10   # alert + DROP
```
Terminal 3 – inspect flow tables during mitigation and **again after hard_timeout expires** (for `s1`, `s2`, `s3`):
```bash
for sw in s1 s2 s3; do sudo ovs-ofctl -O OpenFlow13 dump-flows $sw; done
```
Graphs from the recorded CSV files: `python3 monitoring.py plot results` (or any results folder, e.g. `results/1209-1530/demo`)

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

**Intrusion detection.** A new flow is a TCP SYN (without ACK) deduplicated within the current monitoring interval (with a 0.5 s cross-switch boundary grace so the same SYN crossing `s1–s3` counts once).
At each round boundary, `monitoring.py` freezes the `Packet_In` window, correlates OpenFlow flow/port statistics replies by `(dpid, xid)`, and invokes `controller.py` once that round's flow statistics arrive. `controller.py` cross-checks each SYN-initiating source against the same round's OpenFlow TCP flow-table snapshot (excluding pre-existing entries from earlier intervals, ignoring reverse server SYN-ACK forwarding entries so `h7` is never misclassified, and retaining `Packet_In`-only SYN attempts), computes:
`rate = new flows of the source in the interval / monotonic interval length` (new flows/s), and compares it with the threshold (default 10 new flows/s).
`rate > threshold` → security alert (timestamp, source host/IP, rate, threshold, same-round active flow counts) in the controller log and `security_events.csv`.

**Mitigation and recovery.** The DROP rule (`priority=200`, `hard_timeout=30 s`, `OFPFF_SEND_FLOW_REM`) is sent to every switch, followed by an OpenFlow barrier request tracked by `(dpid, xid)` alongside `EventOFPErrorMsg` error monitoring; when every switch confirms without FlowMod error, the rule is logged as installed and mitigation response time (`time.monotonic()`) is recorded.
Only the attacker → attacked host traffic is dropped, so legitimate hosts still reach h7. When switches report `OFPFlowRemoved` with `OFPRR_HARD_TIMEOUT`, the source is logged as restored (`MITIGATION_EXPIRED`).

**Parameters (`netguardian_config.py`, or environment variables `NG_MONITOR_INTERVAL`, `NG_THRESHOLD`, `NG_MITIGATION_TIMEOUT`, `NG_OUTPUT_DIR`).**
Normal clients open about one connection at a time (< 1 new flow/s); the low-rate h8 test uses 2 new flows/s and the high-rate test 50 new flows/s.
A threshold of 10 new flows/s lies well between them. A 2 s interval smooths short bursts while keeping detection time around 1–2 intervals.

**Metrics (`experiment.py`).** Each evaluation run executes the full sequence (normal RTT → high-rate attack → detection → mitigation verification → timeout recovery + flow-table verification). Average RTT: 20 pings h1 → h7 after a 2-ping warm-up, with normal TCP traffic h3 → h7 running.
Active flows: peak total of non-table-miss entries across complete monitoring rounds containing all three switches (`s1–s3`).
Detection time: timestamp recorded immediately before the first `connect_ex` SYN in `traffic_generator.py` → `ALERT` timestamp. Mitigation response time: `ALERT` → DROP rule confirmed on every switch (`BarrierReply`, monotonic clock). Final averages are computed only when all 5 runs are complete and valid. The IDS skips windows without flow-statistics replies from all three switches. Low-rate verification requires at least one established connection and no corresponding alert. Existing result directories are preserved. Use a fresh `--out` path for a repeat run.
