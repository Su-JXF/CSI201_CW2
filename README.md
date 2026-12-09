# NetGuardian: Enterprise SDN Management Platform

CSI201 Introduction to Networking, Coursework II (AY2026/27 S1).

NetGuardian is a Python-based SDN management platform for a small enterprise network.
A Ryu controller manages three OpenFlow 1.3 switches in a Mininet network and provides
Layer-2 learning, Layer-3 access policy, traffic monitoring, intrusion detection and
automatic mitigation.

## Network

```
                    Ryu controller c0 (127.0.0.1:6633)
                  /            |             \
                 /             |              \
        s1 ----------------- s2 ----------------- s3
        |   |              |   |   |           |   |   |
       h1  h2             h3  h4  h5          h6  h7  h8
   Administration     Staff & Engineering    Services & Guest
   10.0.1.11-12       10.0.2.21-23           10.0.3.31 / .40 / .99
```

h7 is the protected Enterprise Server; h8 is the Security Test Host that generates the abnormal traffic.

## Features

| Area | What the platform does | Code |
|---|---|---|
| Deployment | Builds the network with the Mininet API: OpenFlow 1.3 switches (secure fail mode), remote controller, fixed IP/MAC addresses | `topology.py` |
| Layer 2 | MAC learning per switch, Packet_In handling, forwarding rules with `idle_timeout=5`, permanent table-miss rule | `controller.py` |
| Layer 3 policy | Guest (h6) to Enterprise Server (h7) is dropped by a permanent IPv4 rule; all other listed hosts are allowed | `controller.py` |
| Traffic generation | ICMP, normal TCP and controlled high-rate TCP traffic with configurable rate, duration, destination and port | `traffic_generator.py` |
| Monitoring | Periodic flow and port statistics collected from every switch, saved as CSV, plotted as graphs | `monitoring.py` |
| Intrusion detection | New TCP flows identified by the five-tuple; the new-flow rate (flows/s) is compared with a configurable threshold; security alerts are logged | `controller.py` |
| Mitigation | High-priority DROP rule against the offending host with a finite timeout; legitimate hosts are not affected; the host is restored automatically | `controller.py` |
| Evaluation | Functional demonstration plus five independent runs measuring latency, active flows, detection time and mitigation response time | `experiment.py` |

## Repository layout

```
Codes/
  topology.py            Mininet topology
  controller.py          Ryu controller: L2 switch, policy, intrusion detection, mitigation
  traffic_generator.py   ICMP / TCP / high-rate TCP traffic
  monitoring.py          Statistics collection, CSV output, graphs
  experiment.py          Integration and performance evaluation
  netguardian_config.py  Shared configuration (addresses, links, policy, parameters)
  README.md              Detailed usage, design summary, flow-table layout
```

## Requirements

The module-provided Ubuntu virtual machine: Python 3, Mininet, Open vSwitch, Ryu (OpenFlow 1.3).
No additional packages are needed. `matplotlib` is used for the graphs when installed; otherwise they are written as SVG.

## Quick start

```bash
git clone https://github.com/Su-JXF/CSI201_CW2.git
cd CSI201_CW2/Codes

sudo python3 experiment.py               # demonstration + five evaluation runs
sudo python3 experiment.py --demo-only   # demonstration only
```

To run the controller and the network by hand (screenshots, debugging):

```bash
ryu-manager --ofp-tcp-listen-port 6633 controller.py     # terminal 1
sudo python3 topology.py                                 # terminal 2
```

See [`Codes/README.md`](Codes/README.md) for the step-by-step commands, the output files
and the design details.

## Output

Each `experiment.py` execution writes to its own time-stamped folder, `Codes/results/<MMDD-HHMM>/`: `verification.txt` (PASS/FAIL per requirement),
the controller log, flow-table dumps, `flow_stats.csv`, `port_stats.csv`, `security_events.csv`,
the two graphs (`active_flows`, `traffic_volume`) and `performance_results.csv/.md`
(four metrics for each of the five runs, with average and standard deviation).
