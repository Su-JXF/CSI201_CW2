#!/usr/bin/env python3
"""
topology.py - Task 1: Enterprise SDN Network Deployment.

Builds the NetGuardian enterprise network of Fig. 1 with the Mininet Python API:
  * remote Ryu controller c0 (127.0.0.1:6633),
  * three Open vSwitch switches s1-s3 running OpenFlow 1.3 (fail mode 'secure',
    so they forward only according to the controller's OpenFlow rules),
  * eight hosts h1-h8 with the IP and MAC addresses of Table 1,
  * links h1,h2-s1; h3,h4,h5-s2; h6,h7,h8-s3 and s1-s2-s3.

Usage (two terminals):
  1) ryu-manager --ofp-tcp-listen-port 6633 ryu.app.simple_switch_13   (Task 1 check)
     or ryu-manager --ofp-tcp-listen-port 6633 controller.py           (NetGuardian)
  2) sudo python3 topology.py
Inside the Mininet CLI:  nodes / net / dump / pingall
"""

import argparse
import subprocess

from mininet.cli import CLI
from mininet.log import info, setLogLevel
from mininet.net import Mininet
from mininet.node import Host, OVSKernelSwitch, RemoteController

from netguardian_config import (CONTROLLER_IP, CONTROLLER_PORT, HOSTS,
                                SWITCH_LINKS, SWITCHES)


def build_network(controller_ip=CONTROLLER_IP, controller_port=CONTROLLER_PORT,
                  switch_cls=OVSKernelSwitch):
    """Create (but do not start) the Fig. 1 network and return the Mininet object."""
    net = Mininet(topo=None, build=False, controller=None, autoSetMacs=False)

    info("*** Adding remote Ryu controller c0 (%s:%d)\n" % (controller_ip, controller_port))
    net.addController("c0", controller=RemoteController,
                      ip=controller_ip, port=controller_port)

    info("*** Adding OpenFlow 1.3 switches\n")
    switches = {}
    for name in SWITCHES:
        switches[name] = net.addSwitch(name, cls=switch_cls,
                                       protocols="OpenFlow13", failMode="secure")

    info("*** Adding hosts with the Table 1 IP and MAC addresses\n")
    for name, (_role, ip, mac, access_switch) in HOSTS.items():
        host = net.addHost(name, cls=Host, ip=ip, mac=mac, defaultRoute=None)
        net.addLink(host, switches[access_switch])

    info("*** Adding switch-to-switch links\n")
    for a, b in SWITCH_LINKS:
        net.addLink(switches[a], switches[b])

    return net


def start_network(net):
    """Build and start the network, then prepare the hosts."""
    net.build()
    net.start()
    for host in net.hosts:
        # Table 1 only uses IPv4. Disabling IPv6 stops the hosts' automatic
        # IPv6 neighbour/router messages, so flow tables and statistics only
        # contain the traffic we generate.
        host.cmd("sysctl -w net.ipv6.conf.all.disable_ipv6=1 >/dev/null")
        host.cmd("sysctl -w net.ipv6.conf.default.disable_ipv6=1 >/dev/null")


def openflow_report(net):
    """Return the OpenFlow evidence required by Task 1 as text:
    OpenFlow version, controller connection and flow table of every switch."""
    lines = []
    for sw in net.switches:
        name = sw.name
        lines.append("===== %s =====" % name)
        lines.append("protocols : " + _run(["ovs-vsctl", "get", "bridge", name, "protocols"]))
        lines.append("controller: " + _run(["ovs-vsctl", "get-controller", name]))
        lines.append("connected : " + str(controller_connected(name)))
        lines.append(_run(["ovs-ofctl", "-O", "OpenFlow13", "dump-flows", name]))
    return "\n".join(lines)


def controller_connected(switch_name):
    """True if the switch has an established OpenFlow connection to its controller."""
    raw = _run(["ovs-vsctl", "get", "bridge", switch_name, "controller"]).strip("[] \t\n")
    if not raw:
        return False
    uuids = [u.strip() for u in raw.split(",") if u.strip()]
    return any(_run(["ovs-vsctl", "get", "controller", u, "is_connected"]) == "true" for u in uuids)


def _run(cmd):
    result = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                            universal_newlines=True)
    return result.stdout.strip()


def main():
    parser = argparse.ArgumentParser(description="Deploy the NetGuardian enterprise SDN topology (Task 1).")
    parser.add_argument("--controller-ip", default=CONTROLLER_IP)
    parser.add_argument("--controller-port", type=int, default=CONTROLLER_PORT)
    args = parser.parse_args()

    setLogLevel("info")
    net = build_network(args.controller_ip, args.controller_port)
    start_network(net)
    info("*** Network is up. Try: nodes, net, dump, pingall\n")
    CLI(net)
    net.stop()


if __name__ == "__main__":
    main()
