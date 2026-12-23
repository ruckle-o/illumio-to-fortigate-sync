# illumio-to-fortigate-rsso

Synchronises Illumio PCE workloads into a FortiGate firewall authentication table using **RADIUS Single Sign-On (RSSO)**. Workloads are filtered by Illumio labels and injected as dynamic logon sessions via RADIUS Accounting packets — no static address book entries, no FSSO connector, no LDAP server required.

Tested against **Illumio PCE 22.x / 23.x** and **FortiOS 7.4.8**.

---

## How it works

```
Illumio PCE  ──(HTTPS/REST)──►  illumio_to_fortigate_rsso.py  ──(RADIUS UDP 1813)──►  FortiGate
```

1. The script queries the Illumio PCE REST API for managed workloads matching a set of label filters (e.g. `role=web-server` AND `env=production`).
2. It extracts the hostname and IPv4 addresses of each matching workload.
3. It sends a **RADIUS Accounting-Request Start** packet to the FortiGate for each IP. The FortiGate adds the IP and hostname to its live firewall authentication table and assigns it to the specified RSSO user group.
4. On subsequent runs, **Stop** packets are sent for any IPs that have been removed from Illumio since the last run, keeping the FortiGate in sync.
5. A local state file tracks registered IPs between runs.

The RSSO group can then be referenced directly in **FortiGate firewall policies** as a dynamic source — no policy changes are needed when workloads come and go.

---

## Requirements

- Python **3.10+**
- Illumio PCE with API access
- FortiGate running **FortiOS 7.x** (tested on 7.4.8; works on 6.x and 7.0+)

### Python dependencies

```bash
pip install -r requirements.txt
```

---

## FortiGate setup (one time)

### 1 — Create an RSSO Fabric Connector

**Security Fabric → External Connectors → Create New → RADIUS Single Sign-On Agent**

| Field | Value |
|---|---|
| Name | `illumio-rsso` (any name) |
| Primary FSSO agent | *(leave blank — not needed for RSSO)* |
| Shared secret | Your chosen secret (used as `--fg-rsso-secret`) |
| Send RADIUS Responses | **Enabled** ← critical |

### 2 — Enable RADIUS Accounting on the management interface

**Network → Interfaces → `<management interface>`**  
Under **Administrative Access**, enable **RADIUS Accounting**.

### 3 — Create an RSSO user group

**User & Authentication → User Groups → Create New**

| Field | Value |
|---|---|
| Name | Must match `--rsso-group` value exactly |
| Type | **RADIUS Single Sign-On (RSSO)** |
| RSSO Attribute Value | Must match `--rsso-group` value exactly (case-sensitive) |

### 4 — Reference the group in a firewall policy

Add the RSSO user group as the **Source** in any firewall policy where you want Illumio-labelled workloads to be matched dynamically.

### 5 — Verify after running the script

```
diagnose firewall auth list
```

---

## Installation

```bash
git clone https://github.com/<your-username>/illumio-fortigate-rsso.git
cd illumio-fortigate-rsso
pip install -r requirements.txt
```

---

## Usage

```bash
python illumio_to_fortigate_rsso.py \
    --illumio-host   pce.example.com \
    --illumio-port   8443 \
    --illumio-org    1 \
    --illumio-user   api_key_id \
    --illumio-key    api_secret \
    --illumio-labels role=web-server env=production \
    --fg-host        10.20.38.10 \
    --fg-rsso-secret illumio_shared_secret \
    --rsso-group     Illumio_Web_Prod
```

## CLI Json formatting

```bash
If/when you use the cURL command, use '|python3 -m json.tool' for better formatting. IE piping the cURL command output into the json.tool for readability.
```

### All arguments

#### Illumio PCE

| Argument | Required | Default | Description |
|---|---|---|---|
| `--illumio-host` | ✓ | — | PCE hostname or IP |
| `--illumio-port` | | `8443` | PCE HTTPS port |
| `--illumio-org` | | `1` | PCE Organisation ID |
| `--illumio-user` | ✓ | — | API key ID |
| `--illumio-key` | ✓ | — | API secret key |
| `--illumio-labels` | ✓ | — | One or more `KEY=VALUE` label filters (AND semantics) |

#### FortiGate RSSO

| Argument | Required | Default | Description |
|---|---|---|---|
| `--fg-host` | ✓ | — | FortiGate hostname or IP |
| `--fg-rsso-port` | | `1813` | RADIUS accounting UDP port |
| `--fg-rsso-secret` | ✓ | — | Shared secret (must match FortiGate RSSO connector) |
| `--rsso-group` | ✓ | — | RSSO group name / attribute value |
| `--fg-rsso-timeout` | | `5` | UDP socket timeout in seconds |
| `--fg-rsso-retries` | | `2` | Retransmit attempts per packet on timeout |

#### General

| Argument | Default | Description |
|---|---|---|
| `--state-file` | `.illumio_rsso_state.json` | Path to state file for tracking previous run |
| `--verify-ssl` | `False` | Enable SSL verification for Illumio PCE |
| `--dry-run` | `False` | Print actions without sending any RADIUS packets |

---

## Keeping sessions alive (cron / scheduled task)

RSSO sessions on the FortiGate expire after **480 minutes** (8 hours) by default. Run the script periodically to refresh them. A **Start** packet sent for an already-registered IP resets the session timer.

**Linux/macOS cron example — sync every 30 minutes:**

```cron
*/30 * * * * /usr/bin/python3 /opt/illumio-fortigate-rsso/illumio_to_fortigate_rsso.py \
    --illumio-host pce.example.com \
    --illumio-user api_key_id \
    --illumio-key api_secret \
    --illumio-labels role=web-server env=production \
    --fg-host 10.20.38.10 \
    --fg-rsso-secret illumio_shared_secret \
    --rsso-group Illumio_Web_Prod \
    >> /var/log/illumio-rsso-sync.log 2>&1
```

---

## Security considerations

- **Never commit credentials** to the repository. Use environment variables or a secrets manager and pass values at runtime.
- The `--fg-rsso-secret` is transmitted as part of RADIUS packet authentication (MD5-based). Use a strong, randomly generated secret.
- The state file (`.illumio_rsso_state.json`) contains IP addresses and hostnames. Store it in a location with appropriate access controls.
- In production, pass `--verify-ssl` to enable certificate verification against the Illumio PCE.

---

## Project structure

```
illumio-fortigate-rsso/
├── illumio_to_fortigate_rsso.py   # Main sync script
├── requirements.txt               # Python dependencies
├── .gitignore                     # Excludes credentials and state files
└── README.md                      # This file
```

---

## Troubleshooting

| Symptom | Likely cause | Fix |
|---|---|---|
| `No Accounting-Response` from FortiGate | "Send RADIUS Responses" not enabled on the RSSO connector, or RADIUS Accounting not enabled on the interface | Check FortiGate setup steps 1 and 2 above |
| RSSO group not matched in policy | `--rsso-group` doesn't exactly match the RSSO Attribute Value on the FortiGate user group | Check case-sensitive match |
| Illumio label not found | Label `key=value` doesn't exist in the PCE | Verify with `--dry-run` first |
| Sessions expire quickly | FortiGate session TTL too short | Increase via CLI: `config user setting` → `set auth-timeout 480` |

---

## License

GPL 3.0 License. See the license file
