"""
netguardian_config.py - shared configuration for the NetGuardian platform.

Single source of truth for:
  * Table 1 (host configuration) and Fig. 1 (which switch each host is on),
  * Table 2 (enterprise communication policy),
  * tunable parameters (monitoring interval, detection threshold, timeouts).

topology.py, controller.py, monitoring.py, traffic_generator.py and
experiment.py all import from here, so a value is changed in one place only.

Every tunable parameter can be overridden with an environment variable
(e.g. NG_THRESHOLD=15 ryu-manager controller.py). experiment.py uses this
to pass its command-line options to the Ryu controller process.
"""

import os

# --------------------------------------------------------------------------
# Controller connection (Fig. 1: Ryu controller c0 at 127.0.0.1:6633)
# --------------------------------------------------------------------------
CONTROLLER_IP = "127.0.0.1"
CONTROLLER_PORT = 6633  # ryu-manager must listen here: --ofp-tcp-listen-port 6633

# --------------------------------------------------------------------------
# Table 1 - Host configuration, plus the access switch of each host (Fig. 1)
# --------------------------------------------------------------------------
HOSTS = {
    # name: (role, IP/prefix, MAC, access switch)
    "h1": ("Administrator 1", "10.0.1.11/16", "00:00:00:00:01:11", "s1"),
    "h2": ("Administrator 2", "10.0.1.12/16", "00:00:00:00:01:12", "s1"),
    "h3": ("Staff 1", "10.0.2.21/16", "00:00:00:00:02:11", "s2"),
    "h4": ("Staff 2", "10.0.2.22/16", "00:00:00:00:02:12", "s2"),
    "h5": ("Engineering", "10.0.2.23/16", "00:00:00:00:02:13", "s2"),
    "h6": ("Guest", "10.0.3.31/16", "00:00:00:00:03:11", "s3"),
    "h7": ("Enterprise Server", "10.0.3.40/16", "00:00:00:00:03:20", "s3"),
    "h8": ("Security Test Host", "10.0.3.99/16", "00:00:00:00:03:99", "s3"),
}

SWITCHES = ["s1", "s2", "s3"]
SWITCH_LINKS = [("s1", "s2"), ("s2", "s3")]  # Fig. 1: s1 - s2 - s3


def host_ip(name):
    """IP address of a host without the prefix length, e.g. '10.0.3.40'."""
    return HOSTS[name][1].split("/")[0]


# Reverse lookup used in controller logs and security alerts.
IP_TO_HOST = {host_ip(name): name for name in HOSTS}

PROTECTED_SERVER = "h7"   # Enterprise Server
SECURITY_TEST_HOST = "h8"

# --------------------------------------------------------------------------
# Table 2 - Enterprise communication policy (source -> Enterprise Server h7)
# --------------------------------------------------------------------------
POLICY = [
    # (source hosts, destination host, action)
    (("h1", "h2"), "h7", "allow"),   # Administrators
    (("h3", "h4"), "h7", "allow"),   # Staff
    (("h5",), "h7", "allow"),        # Engineering
    (("h6",), "h7", "deny"),         # Guest
]

# (source IP, destination IP) pairs that must be dropped.
DENIED_PAIRS = [
    (host_ip(src), host_ip(dst))
    for srcs, dst, action in POLICY if action == "deny"
    for src in srcs
]


# --------------------------------------------------------------------------
# Tunable parameters (environment variable overrides the default)
# --------------------------------------------------------------------------
def _setting(name, default, cast):
    value = os.environ.get(name)
    return cast(value) if value not in (None, "") else default


# Task 2: idle timeout of every dynamically installed forwarding entry.
IDLE_TIMEOUT = 5

# Task 3/4: statistics polling period = IDS monitoring interval (seconds).
MONITOR_INTERVAL = _setting("NG_MONITOR_INTERVAL", 2.0, float)

# Task 4: alert when a source creates more new TCP flows per second than this.
DETECTION_THRESHOLD = _setting("NG_THRESHOLD", 10.0, float)

# Task 4: lifetime (hard timeout) of the mitigation DROP rule (seconds).
MITIGATION_TIMEOUT = _setting("NG_MITIGATION_TIMEOUT", 30, int)

# Where the controller writes flow_stats.csv, port_stats.csv, security_events.csv.
OUTPUT_DIR = _setting("NG_OUTPUT_DIR", "results", str)

# TCP port of the service run on h7 by traffic_generator.py.
SERVER_TCP_PORT = 5001

# --------------------------------------------------------------------------
# OpenFlow rule priorities and cookies (cookies label each rule type so the
# rule can be recognised in ovs-ofctl dump-flows and in flow statistics)
# --------------------------------------------------------------------------
PRIORITY_TABLE_MISS = 0
PRIORITY_FORWARDING = 10
PRIORITY_POLICY = 100
PRIORITY_MITIGATION = 200

COOKIE_TABLE_MISS = 0x0
COOKIE_FORWARDING = 0x1
COOKIE_POLICY = 0x2
COOKIE_MITIGATION = 0x3
