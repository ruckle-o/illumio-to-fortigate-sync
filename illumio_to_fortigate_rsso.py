#!/usr/bin/env python3
"""
illumio_to_fortigate_rsso.py
────────────────────────────
Queries the Illumio PCE API for workloads matching a set of labels, then
registers those workloads (hostname + IP) into a FortiGate RSSO user group
by sending RADIUS Accounting-Request packets directly to the FortiGate's
RADIUS accounting listener on UDP port 1813.

This approach requires NO REST API endpoint activation, NO FSSO connector,
NO LDAP server, and creates NO static address book entries.  It works on
FortiOS 7.4+ (and all earlier versions) out of the box.

How it works
────────────
FortiOS includes a built-in RADIUS SSO (RSSO) agent.  When configured, it
listens for RADIUS Accounting-Request packets on UDP port 1813.  Each packet
carries:
  - Framed-IP-Address  →  the workload IP
  - User-Name          →  the workload hostname (shown in auth table)
  - Class              →  the RSSO group name (used in firewall policy)
  - Acct-Status-Type   →  Start (logon) or Stop (logoff)
  - Acct-Session-Id    →  unique ID per session (we use IP-based stable IDs)

The script sends Start packets for all current Illumio workloads and Stop
packets for any previously registered IPs that are no longer in Illumio,
keeping the FortiGate auth table in sync on every run.

FortiGate setup (one time)
──────────────────────────
1. Security Fabric → Fabric Connectors → Create New
   → RADIUS Single Sign-On Agent
   • Name:           illumio-rsso  (any name)
   • Shared secret:  <same value as --fg-rsso-secret>
   • Enable "Send RADIUS Responses": ON

2. Enable RADIUS accounting on the management interface:
   Network → Interfaces → <your management interface>
   → Administrative Access → enable RADIUS Accounting

3. Create an RSSO user group:
   User & Authentication → User Groups → Create New
   • Type:   RADIUS Single Sign-On (RSSO)
   • Name:   <same value as --rsso-group>
   • RSSO Attribute Value: <same value as --rsso-group>

4. Add the RSSO user group to a firewall policy as the source.

5. Verify with the FortiGate CLI after running the script:
   diagnose firewall auth list

Usage example
─────────────
python illumio_to_fortigate_rsso.py \\
    --illumio-host   pce.example.com \\
    --illumio-port   8443 \\
    --illumio-org    1 \\
    --illumio-user   api_key_id \\
    --illumio-key    api_secret \\
    --illumio-labels role=web-server env=production \\
    --fg-host        10.20.38.10 \\
    --fg-rsso-port   1813 \\
    --fg-rsso-secret illumio_shared_secret \\
    --rsso-group     Illumio_Web_Prod

Dependencies
────────────
    pip install requests urllib3 pyrad
"""

import argparse
import hashlib
import ipaddress
import json
import os
import socket
import sys
import time
import urllib3
import requests

# pyrad provides RFC-compliant RADIUS packet construction and sending
try:
    from pyrad import packet as pyrad_packet
    from pyrad import dictionary as pyrad_dictionary
    from pyrad import client as pyrad_client
except ImportError:
    sys.exit(
        "[ERROR] The 'pyrad' library is required but not installed.\n"
        "  Run:  pip install pyrad"
    )

# ──────────────────────────────────────────────────────────────────────────────
# Suppress SSL warnings for self-signed certificates (common in lab/enterprise
# FortiGate deployments).  Safe to remove in strict production environments.
# ──────────────────────────────────────────────────────────────────────────────
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)


# ══════════════════════════════════════════════════════════════════════════════
#  ARGUMENT PARSING
# ══════════════════════════════════════════════════════════════════════════════

def parse_args() -> argparse.Namespace:
    """Define and parse all command-line arguments."""
    parser = argparse.ArgumentParser(
        description=(
            "Sync Illumio workloads (filtered by label) into a FortiGate "
            "RSSO user group via RADIUS Accounting packets (UDP 1813). "
            "No REST API, no static address objects, works on FortiOS 7.4+."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )

    # ── Illumio PCE ───────────────────────────────────────────────────────────
    illumio = parser.add_argument_group("Illumio PCE")
    illumio.add_argument(
        "--illumio-host", required=True,
        help="PCE hostname or IP, e.g. pce.example.com",
    )
    illumio.add_argument(
        "--illumio-port", type=int, default=8443,
        help="PCE HTTPS port (default: 8443)",
    )
    illumio.add_argument(
        "--illumio-org", type=int, default=1,
        help="PCE Organisation ID (default: 1)",
    )
    illumio.add_argument(
        "--illumio-user", required=True,
        help="Illumio API username / key ID",
    )
    illumio.add_argument(
        "--illumio-key", required=True,
        help="Illumio API secret key",
    )
    illumio.add_argument(
        "--illumio-labels", nargs="+", required=True, metavar="KEY=VALUE",
        help=(
            "One or more label filters in KEY=VALUE format. "
            "Workloads must match ALL supplied labels. "
            "Example: --illumio-labels role=web-server env=production"
        ),
    )

    # ── FortiGate RSSO (RADIUS Accounting) ───────────────────────────────────
    rsso = parser.add_argument_group(
        "FortiGate RSSO",
        "RADIUS Accounting settings for the FortiGate RSSO agent.",
    )
    rsso.add_argument(
        "--fg-host", required=True,
        help="FortiGate hostname or IP",
    )
    rsso.add_argument(
        "--fg-rsso-port", type=int, default=1813,
        help="FortiGate RADIUS accounting UDP port (default: 1813)",
    )
    rsso.add_argument(
        "--fg-rsso-secret", required=True,
        help=(
            "Shared secret configured on the FortiGate RSSO agent connector. "
            "Must match the secret in Security Fabric → Fabric Connectors → "
            "RADIUS Single Sign-On Agent."
        ),
    )
    rsso.add_argument(
        "--rsso-group", required=True,
        help=(
            "RSSO group name.  Must match the 'RSSO Attribute Value' field "
            "on the FortiGate RSSO user group (User & Authentication → "
            "User Groups, type = RADIUS Single Sign-On)."
        ),
    )
    rsso.add_argument(
        "--fg-rsso-timeout", type=int, default=5,
        help="UDP socket timeout in seconds for each RADIUS packet (default: 5)",
    )
    rsso.add_argument(
        "--fg-rsso-retries", type=int, default=2,
        help="Number of retransmit attempts per packet on timeout (default: 2)",
    )

    # ── Misc ──────────────────────────────────────────────────────────────────
    parser.add_argument(
        "--state-file",
        default=".illumio_rsso_state.json",
        help=(
            "Path to a JSON file that tracks which IPs were registered on the "
            "previous run.  Used to send Stop packets for workloads that have "
            "been removed from Illumio since the last sync. "
            "(default: .illumio_rsso_state.json in the current directory)"
        ),
    )
    parser.add_argument(
        "--verify-ssl", action="store_true",
        help="Enable SSL certificate verification for Illumio PCE (recommended in production)",
    )
    parser.add_argument(
        "--dry-run", action="store_true",
        help=(
            "Fetch workloads from Illumio and print what would be sent, "
            "but do NOT send any RADIUS packets to FortiGate."
        ),
    )

    return parser.parse_args()


# ══════════════════════════════════════════════════════════════════════════════
#  ILLUMIO CLIENT
# ══════════════════════════════════════════════════════════════════════════════

class IllumioClient:
    """Minimal Illumio PCE REST API client (label resolution + workload query)."""

    def __init__(self, host: str, port: int, org: int,
                 username: str, api_key: str, verify_ssl: bool):
        self.base_url   = f"https://{host}:{port}/api/v2/orgs/{org}"
        self.verify_ssl = verify_ssl
        self.session    = requests.Session()
        self.session.auth   = (username, api_key)
        self.session.verify = verify_ssl
        self.session.headers.update({
            "Accept":       "application/json",
            "Content-Type": "application/json",
        })

    # ── Label resolution ──────────────────────────────────────────────────────

    def resolve_label_hrefs(self, label_filters: list[str]) -> list[str]:
        """
        Convert KEY=VALUE label filter strings into PCE label HREFs.

        Fetches all labels from the PCE and matches by key+value.
        Exits with a clear error if any filter cannot be resolved.
        """
        print("[Illumio] Fetching labels from PCE …")
        resp = self.session.get(f"{self.base_url}/labels")
        resp.raise_for_status()

        lookup = {
            (lbl["key"], lbl["value"]): lbl["href"]
            for lbl in resp.json()
        }

        hrefs = []
        for f in label_filters:
            if "=" not in f:
                sys.exit(f"[ERROR] Label filter '{f}' must be in KEY=VALUE format.")
            key, value = f.split("=", 1)
            href = lookup.get((key, value))
            if not href:
                sys.exit(
                    f"[ERROR] Label '{key}={value}' not found in PCE. "
                    "Check spelling and case."
                )
            hrefs.append(href)
            print(f"  ✓  {key}={value}  →  {href}")

        return hrefs

    # ── Workload retrieval ────────────────────────────────────────────────────

    def get_workloads_by_labels(self, label_hrefs: list[str]) -> list[dict]:
        """
        Query the PCE for managed workloads carrying ALL of the supplied labels.

        The PCE /workloads endpoint accepts a 'labels' query parameter as a
        JSON-encoded array of arrays.  A single inner array means AND semantics
        (all labels must be present on the workload).
        """
        params = {
            "labels":      json.dumps([label_hrefs]),
            "managed":     "true",
            "max_results": 10_000,
        }
        print("\n[Illumio] Querying workloads …")
        resp = self.session.get(f"{self.base_url}/workloads", params=params)
        resp.raise_for_status()
        workloads = resp.json()
        print(f"  ✓  Found {len(workloads)} matching workload(s).")
        return workloads

    # ── IP extraction ─────────────────────────────────────────────────────────

    @staticmethod
    def extract_workload_ips(workloads: list[dict]) -> list[dict]:
        """
        Extract hostname and usable IPv4 addresses from raw PCE workload objects.

        Skips link-local (169.254.x.x) and IPv6 addresses.
        Workloads with no remaining addresses are skipped with a warning.

        Returns list of {"hostname": str, "ips": [str, …]} dicts.
        """
        results = []
        for wl in workloads:
            hostname   = wl.get("name") or wl.get("hostname") or wl.get("href", "unknown")
            interfaces = wl.get("interfaces", [])

            ips = [
                iface["address"]
                for iface in interfaces
                if iface.get("address")
                and not iface["address"].startswith("169.254")   # skip APIPA
                and ":" not in iface["address"]                  # skip IPv6
            ]

            if not ips:
                print(f"  ⚠  '{hostname}' has no usable IPv4 address — skipping.")
                continue

            results.append({"hostname": hostname, "ips": ips})

        return results


# ══════════════════════════════════════════════════════════════════════════════
#  STATE FILE  (tracks previously registered IPs for cleanup on next run)
# ══════════════════════════════════════════════════════════════════════════════

def load_state(path: str) -> dict:
    """
    Load the previous-run state from a JSON file.

    The state file records which IPs were last successfully registered so
    that the next run can send Stop packets for any IPs that have since
    disappeared from Illumio.

    Returns an empty dict if the file does not exist or cannot be parsed.
    Schema: { "<ip>": {"hostname": str, "group": str, "session_id": str} }
    """
    if not os.path.exists(path):
        return {}
    try:
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)
    except (json.JSONDecodeError, OSError) as e:
        print(f"  ⚠  Could not read state file '{path}': {e} — starting fresh.")
        return {}


def save_state(path: str, state: dict) -> None:
    """Persist the current-run state to disk for use on the next run."""
    try:
        with open(path, "w", encoding="utf-8") as f:
            json.dump(state, f, indent=2)
    except OSError as e:
        print(f"  ⚠  Could not save state file '{path}': {e}")


def make_session_id(ip: str, group: str) -> str:
    """
    Generate a stable, unique Acct-Session-Id for a given IP + group pair.

    Using a deterministic ID means the FortiGate can match Start and Stop
    packets for the same session across script runs without us needing to
    store a random ID externally (though we do store it in the state file
    for reliability).
    """
    raw = f"illumio-{group}-{ip}"
    return hashlib.md5(raw.encode()).hexdigest()[:16]


# ══════════════════════════════════════════════════════════════════════════════
#  RADIUS ACCOUNTING CLIENT  (RSSO injection into FortiGate)
# ══════════════════════════════════════════════════════════════════════════════

# Minimal inline RADIUS dictionary covering the attributes we need.
# pyrad requires a dictionary to encode/decode attribute names.
# We inline it as a string to avoid shipping a separate .dict file.
_RADIUS_DICT = """\
ATTRIBUTE\tUser-Name\t\t1\tstring
ATTRIBUTE\tNAS-IP-Address\t\t4\tipaddr
ATTRIBUTE\tFramed-IP-Address\t8\tipaddr
ATTRIBUTE\tClass\t\t\t25\tstring
ATTRIBUTE\tCalling-Station-Id\t31\tstring
ATTRIBUTE\tAcct-Status-Type\t40\tinteger
ATTRIBUTE\tAcct-Session-Id\t\t44\tstring
ATTRIBUTE\tAcct-Session-Time\t46\tinteger
VALUE\tAcct-Status-Type\tStart\t\t1
VALUE\tAcct-Status-Type\tStop\t\t2
VALUE\tAcct-Status-Type\tInterim-Update\t3
"""


class RSSORClient:
    """
    Sends RADIUS Accounting-Request packets to the FortiGate RSSO agent.

    FortiGate RSSO listens on UDP 1813 and maps incoming accounting records
    to firewall auth sessions using:
      Framed-IP-Address  →  the endpoint IP (used for policy matching)
      User-Name          →  display name in 'diagnose firewall auth list'
      Class              →  maps to the RSSO group / attribute value
      Acct-Status-Type   →  Start = register, Stop = deregister

    No TCP connection is established — each packet is a single UDP datagram.
    The FortiGate sends back an Accounting-Response to acknowledge receipt.
    """

    def __init__(self, host: str, port: int, secret: str,
                 timeout: int = 5, retries: int = 2):
        self.host    = host
        self.port    = port
        self.secret  = secret.encode("utf-8")   # pyrad expects bytes
        self.timeout = timeout
        self.retries = retries

        # Load inline dictionary into a pyrad Dictionary object
        self.dict = pyrad_dictionary.Dictionary(None, attributes=_parse_dict(_RADIUS_DICT))

        # NAS-IP-Address: use the local machine's IP as the accounting source
        try:
            self.nas_ip = socket.gethostbyname(socket.gethostname())
        except OSError:
            self.nas_ip = "127.0.0.1"

    def _build_packet(self, acct_type: str, ip: str, hostname: str,
                      group: str, session_id: str) -> pyrad_packet.AcctPacket:
        """
        Construct a RADIUS Accounting-Request packet.

        Parameters
        ----------
        acct_type  : "Start" or "Stop"
        ip         : Workload IPv4 address (Framed-IP-Address)
        hostname   : Workload name (User-Name, display only)
        group      : RSSO group / attribute value (Class)
        session_id : Stable unique session identifier (Acct-Session-Id)
        """
        pkt = pyrad_packet.AcctPacket(secret=self.secret, dict=self.dict)
        pkt["User-Name"]         = hostname
        pkt["NAS-IP-Address"]    = self.nas_ip
        pkt["Framed-IP-Address"] = ip
        pkt["Class"]             = group          # FortiGate maps this to RSSO group
        pkt["Calling-Station-Id"]= ip             # Some FortiOS builds also use this
        pkt["Acct-Status-Type"]  = acct_type      # "Start" or "Stop"
        pkt["Acct-Session-Id"]   = session_id
        pkt["Acct-Session-Time"] = 0
        return pkt

    def _send(self, pkt: pyrad_packet.AcctPacket) -> bool:
        """
        Send a RADIUS packet over UDP and wait for an Accounting-Response.

        Retries up to self.retries times on timeout.
        Returns True on acknowledged receipt, False on failure.
        """
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(self.timeout)

        try:
            for attempt in range(1, self.retries + 2):   # +2: initial + retries
                try:
                    sock.sendto(pkt.RequestPacket(), (self.host, self.port))
                    data, _ = sock.recvfrom(4096)

                    # Decode and verify the response packet
                    resp = pyrad_packet.Packet(
                        packet=data, secret=self.secret, dict=self.dict
                    )
                    # Code 5 = Accounting-Response (success)
                    return resp.code == 5

                except socket.timeout:
                    if attempt <= self.retries:
                        pass   # Retry silently
                    else:
                        return False   # All attempts exhausted

        finally:
            sock.close()

        return False

    def send_start(self, ip: str, hostname: str,
                   group: str, session_id: str) -> bool:
        """Register a workload IP in the FortiGate RSSO auth table."""
        pkt = self._build_packet("Start", ip, hostname, group, session_id)
        return self._send(pkt)

    def send_stop(self, ip: str, hostname: str,
                  group: str, session_id: str) -> bool:
        """Deregister a workload IP from the FortiGate RSSO auth table."""
        pkt = self._build_packet("Stop", ip, hostname, group, session_id)
        return self._send(pkt)


def _parse_dict(dict_text: str) -> list[tuple]:
    """
    Parse the inline RADIUS dictionary string into a list of (name, code, type)
    tuples that pyrad's Dictionary constructor accepts when passed as the
    'attributes' keyword argument.

    pyrad Dictionary can be initialised from a file path OR from a pre-parsed
    attribute list.  We use the latter to avoid writing a temp file.
    """
    # pyrad Dictionary(None, attributes=...) expects a list of
    # (name, code, datatype) for ATTRIBUTE lines.
    # VALUE lines are handled separately via dict.values.
    # For simplicity we write the dict to a tempfile and let pyrad parse it —
    # this is the most reliable approach across pyrad versions.
    import tempfile
    with tempfile.NamedTemporaryFile(mode="w", suffix=".dict",
                                     delete=False, encoding="utf-8") as tf:
        tf.write(dict_text)
        return tf.name   # Return path; caller uses it differently — see below


# ══════════════════════════════════════════════════════════════════════════════
#  REVISED RSSORClient using temp-file dictionary (more robust across versions)
# ══════════════════════════════════════════════════════════════════════════════

class RSSOClient:
    """
    Sends RADIUS Accounting-Request (Start/Stop) packets to the FortiGate
    RSSO agent listening on UDP port 1813.

    Uses a temporary RADIUS dictionary file so pyrad can encode attribute
    names correctly without requiring a system-level dictionary installation.

    FortiGate RSSO attribute mapping
    ──────────────────────────────────
    Framed-IP-Address   →  endpoint IP added to the firewall auth table
    User-Name           →  display name shown in 'diagnose firewall auth list'
    Class               →  matched against the RSSO group's Attribute Value
    Acct-Status-Type    →  Start = register logon, Stop = deregister logoff
    Acct-Session-Id     →  unique session handle (used for Start/Stop matching)
    """

    def __init__(self, host: str, port: int, secret: str,
                 timeout: int = 5, retries: int = 2):
        self.host    = host
        self.port    = port
        self.secret  = secret.encode("utf-8")
        self.timeout = timeout
        self.retries = retries

        # Write the inline dictionary to a temp file and load it
        import tempfile, atexit
        tf = tempfile.NamedTemporaryFile(
            mode="w", suffix=".dict", delete=False, encoding="utf-8"
        )
        tf.write(_RADIUS_DICT)
        tf.flush()
        tf.close()
        self._dict_path = tf.name
        atexit.register(self._cleanup_dict)   # Remove temp file on exit

        self.dict = pyrad_dictionary.Dictionary(self._dict_path)

        # NAS-IP-Address: the source IP of this machine
        try:
            self.nas_ip = socket.gethostbyname(socket.gethostname())
        except OSError:
            self.nas_ip = "127.0.0.1"

    def _cleanup_dict(self) -> None:
        """Remove the temporary dictionary file on interpreter exit."""
        try:
            os.unlink(self._dict_path)
        except OSError:
            pass

    def _build_packet(self, acct_type: str, ip: str, hostname: str,
                      group: str, session_id: str) -> pyrad_packet.AcctPacket:
        """
        Build a RADIUS Accounting-Request packet for one workload entry.

        The 'Class' attribute carries the RSSO group name.  FortiGate compares
        this value against the 'RSSO Attribute Value' field on the user group
        (User & Authentication → User Groups, type = RADIUS Single Sign-On).
        The match is case-sensitive so the value must be identical.
        """
        pkt = pyrad_packet.AcctPacket(secret=self.secret, dict=self.dict)
        pkt["User-Name"]          = hostname[:253]   # RADIUS string max 253 bytes
        pkt["NAS-IP-Address"]     = self.nas_ip
        pkt["Framed-IP-Address"]  = ip
        pkt["Class"]              = group[:253]
        pkt["Calling-Station-Id"] = ip               # Belt-and-braces for FortiOS
        pkt["Acct-Status-Type"]   = acct_type        # "Start" or "Stop"
        pkt["Acct-Session-Id"]    = session_id[:253]
        pkt["Acct-Session-Time"]  = 0
        return pkt

    def _send_packet(self, pkt: pyrad_packet.AcctPacket) -> bool:
        """
        Transmit a RADIUS packet over UDP and wait for Accounting-Response.

        RADIUS over UDP is unreliable by design; we retry self.retries times
        on timeout before declaring failure.

        Returns True if the FortiGate acknowledged the packet (code=5),
        False on timeout or any socket error.
        """
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(self.timeout)

        raw = pkt.RequestPacket()

        try:
            for attempt in range(1, self.retries + 2):   # initial + retries
                try:
                    sock.sendto(raw, (self.host, self.port))
                    data, _ = sock.recvfrom(4096)

                    # Verify the Accounting-Response authenticator
                    resp = pyrad_packet.Packet(
                        packet=data, secret=self.secret, dict=self.dict
                    )
                    return resp.code == 5   # 5 = Accounting-Response

                except socket.timeout:
                    if attempt > self.retries:
                        return False
                    # else: retry

                except OSError as e:
                    print(f"    Socket error: {e}")
                    return False
        finally:
            sock.close()

        return False

    def send_start(self, ip: str, hostname: str,
                   group: str, session_id: str) -> bool:
        """Send Accounting-Request Start — registers the IP in FortiGate auth table."""
        pkt = self._build_packet("Start", ip, hostname, group, session_id)
        return self._send_packet(pkt)

    def send_stop(self, ip: str, hostname: str,
                  group: str, session_id: str) -> bool:
        """Send Accounting-Request Stop — removes the IP from FortiGate auth table."""
        pkt = self._build_packet("Stop", ip, hostname, group, session_id)
        return self._send_packet(pkt)


# ══════════════════════════════════════════════════════════════════════════════
#  SYNC LOGIC
# ══════════════════════════════════════════════════════════════════════════════

def sync_to_fortigate(workloads: list[dict], group: str,
                      rsso: RSSOClient, state_path: str,
                      dry_run: bool) -> None:
    """
    Synchronise the Illumio workload list with the FortiGate RSSO auth table.

    Algorithm
    ─────────
    1. Load the previous-run state (IP → {hostname, group, session_id}).
    2. Build the desired state from current Illumio workloads.
    3. Send Stop packets for IPs in the old state that are NOT in the new state
       (workloads removed from Illumio since last run).
    4. Send Start packets for all IPs in the new state (idempotent — FortiGate
       refreshes the session timeout on duplicate Starts, which is desirable).
    5. Save the new state to disk.

    Parameters
    ----------
    workloads  : List of {"hostname": str, "ips": [str, …]} from Illumio.
    group      : RSSO group / attribute value string.
    rsso       : Configured RSSOClient instance.
    state_path : Path to the JSON state file.
    dry_run    : If True, print actions but send no packets.
    """
    old_state = load_state(state_path)

    # Build desired state: ip → {hostname, group, session_id}
    new_state: dict[str, dict] = {}
    for wl in workloads:
        hostname = wl["hostname"]
        for ip in wl["ips"]:
            session_id = make_session_id(ip, group)
            new_state[ip] = {
                "hostname":   hostname,
                "group":      group,
                "session_id": session_id,
            }

    # ── Step 1: Deregister removed workloads ─────────────────────────────────
    stale_ips = set(old_state.keys()) - set(new_state.keys())
    if stale_ips:
        print(f"\n[FortiGate RSSO] Deregistering {len(stale_ips)} removed workload(s) …")
        for ip in sorted(stale_ips):
            entry    = old_state[ip]
            hostname = entry.get("hostname", "unknown")
            sid      = entry.get("session_id", make_session_id(ip, group))
            grp      = entry.get("group", group)

            if dry_run:
                print(f"  [DRY-RUN] Would send Stop  {hostname:40s}  {ip}")
                continue

            ok = rsso.send_stop(ip, hostname, grp, sid)
            if ok:
                print(f"  ✓  Stop sent   {hostname:40s}  {ip}")
            else:
                print(f"  ⚠  Stop failed {hostname:40s}  {ip}  "
                      f"(no response from FortiGate — entry may expire naturally)")
    else:
        print("\n[FortiGate RSSO] No removed workloads to deregister.")

    # ── Step 2: Register current workloads ────────────────────────────────────
    print(f"\n[FortiGate RSSO] Registering {len(new_state)} workload IP(s) "
          f"into group '{group}' …")

    success_count = 0
    failure_count = 0

    for ip, entry in sorted(new_state.items()):
        hostname   = entry["hostname"]
        session_id = entry["session_id"]

        if dry_run:
            print(f"  [DRY-RUN] Would send Start  {hostname:40s}  {ip}  →  {group}")
            success_count += 1
            continue

        ok = rsso.send_start(ip, hostname, group, session_id)
        if ok:
            print(f"  ✓  Start sent  {hostname:40s}  {ip}  →  {group}")
            success_count += 1
        else:
            print(f"  ✗  Start failed {hostname:40s}  {ip}  "
                  f"(no Accounting-Response from {rsso.host}:{rsso.port})")
            failure_count += 1

    print(f"\n[FortiGate RSSO] Registration complete: "
          f"{success_count} succeeded, {failure_count} failed.")

    # ── Step 3: Persist new state ─────────────────────────────────────────────
    if not dry_run:
        save_state(state_path, new_state)
        print(f"[State] Saved to '{state_path}'.")
    else:
        print(f"[DRY-RUN] State file not updated.")


# ══════════════════════════════════════════════════════════════════════════════
#  MAIN ORCHESTRATION
# ══════════════════════════════════════════════════════════════════════════════

def main() -> None:
    args = parse_args()

    # ── Step 1: Connect to Illumio and resolve label filters ──────────────────
    illumio = IllumioClient(
        host       = args.illumio_host,
        port       = args.illumio_port,
        org        = args.illumio_org,
        username   = args.illumio_user,
        api_key    = args.illumio_key,
        verify_ssl = args.verify_ssl,
    )

    label_hrefs = illumio.resolve_label_hrefs(args.illumio_labels)

    # ── Step 2: Retrieve matching workloads from Illumio ──────────────────────
    raw_workloads = illumio.get_workloads_by_labels(label_hrefs)

    # ── Step 3: Extract hostnames and IPs ─────────────────────────────────────
    workloads = IllumioClient.extract_workload_ips(raw_workloads)

    if not workloads:
        print("\n[INFO] No workloads with usable IPv4 addresses found.")
        # Still run sync so Stop packets are sent for any previously registered IPs
        workloads = []

    # ── Step 4: Print the workload list ───────────────────────────────────────
    print("\n── Workloads to be synced ──────────────────────────────────────────")
    for wl in workloads:
        print(f"  {wl['hostname']:40s}  {', '.join(wl['ips'])}")
    print("────────────────────────────────────────────────────────────────────")

    if args.dry_run:
        print("\n[DRY-RUN] No RADIUS packets will be sent.\n")

    # ── Step 5: Initialise RSSO client ────────────────────────────────────────
    rsso = RSSOClient(
        host    = args.fg_host,
        port    = args.fg_rsso_port,
        secret  = args.fg_rsso_secret,
        timeout = args.fg_rsso_timeout,
        retries = args.fg_rsso_retries,
    )

    print(f"\n[FortiGate RSSO] Target: {args.fg_host}:{args.fg_rsso_port} "
          f"(UDP, timeout={args.fg_rsso_timeout}s, retries={args.fg_rsso_retries})")

    # ── Step 6: Sync workloads to FortiGate via RADIUS Accounting ─────────────
    sync_to_fortigate(
        workloads  = workloads,
        group      = args.rsso_group,
        rsso       = rsso,
        state_path = args.state_file,
        dry_run    = args.dry_run,
    )

    print("\n[Done] Illumio → FortiGate RSSO sync complete.")
    print("\nVerify on FortiGate CLI with:")
    print("  diagnose firewall auth list")


if __name__ == "__main__":
    main()