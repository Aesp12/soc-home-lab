# Troubleshooting log

Real problems hit while building the lab, how each was diagnosed, and the fix.

## Log pipeline checklist

When logs don't show up, check each link in order:

1. Is the source generating events? `Get-Service Sysmon64`
2. Is the forwarder running? `Get-Service SplunkForwarder`
3. Can the endpoint reach the indexer? `Test-NetConnection 192.168.56.10 -Port 9997`
4. Is the indexer listening? `sudo ss -tlnp | grep 9997`
5. Does the forwarder config say what you think? `splunk.exe btool inputs list WinEventLog --debug`
6. Are labels and timestamps right? `index=... | stats count latest(_time) by index, host, source`

## Issues

| Problem | How it was found | Fix |
| --- | --- | --- |
| Ubuntu got 192.168.56.103 from DHCP instead of the static .10 | `ip a` | Set a static IP with netplan; fixed two YAML errors (indentation, "expected sequence"); validated with `netplan generate`, applied with `netplan try` |
| SSH "connection timed out", then "connection refused" | Timed out = VM off; refused = host up, nothing on port 22 | `sudo systemctl enable --now ssh` |
| Wrong installer hash | Compared against the Windows `.msi` hash by mistake | A hash only proves integrity for the exact same file name; used the Linux `.deb` hash |
| Temporary file server clashed with Splunk Web | `python3 -m http.server` defaults to port 8000 | Used port 8080, bound to the lab interface only (`--bind 192.168.56.10`), stopped after the transfer |
| No forwarded events at all | `btool` showed `index = Sysmon` | Splunk index names are lowercase; changed to `sysmon` |
| `Restart-Service SplunkForwarder` refused | Protected agent service | Restarted from Services; protected agents defend against attackers disabling logging (T1562) |
| Windows logs arrived, Sysmon didn't | Forwarder runs as a limited virtual account | Added `NT SERVICE\SplunkForwarder` to Event Log Readers (least privilege) instead of running as SYSTEM |
| Sysmon fields (Image, ParentImage) not extracted | `stats count by sourcetype, source` showed source `WinEventLog:...` | Installed the Splunk Add-on for Sysmon and set `source = XmlWinEventLog:Microsoft-Windows-Sysmon/Operational` |
| New events "missing" after a snapshot restore | Latest `_time` per source was hours behind | Restoring a live snapshot rewound the VM clock; synced the time. Accurate time is critical for SIEM timelines |
| VM's hard disk detached by mistake | Settings showed only the ISO under the controller | Restored a snapshot (snapshots include VM settings); removed only the optical drive |

## Security event during setup

A mistyped install URL (`raw.ithubusercontent.com` instead of `raw.githubusercontent.com`) reached a typosquat-style domain. Windows Defender's AMSI scanner blocked the downloaded content before it executed (Severe, Trojan, Quarantined). Even though it was blocked, the VM was restored to a known-good snapshot so later detection results wouldn't be contaminated. Atomic Red Team was then installed by downloading files to disk instead of running a script directly from the internet.

| Mistyped URL blocked by AMSI | Defender Protection history |
| --- | --- |
| ![Typosquat URL blocked by AMSI](evidence/troubleshooting-typosquat-url-blocked-by-amsi.png) | ![Defender: Threat blocked, Severe, Trojan, Quarantined](evidence/troubleshooting-defender-amsi-blocked-typosquat.png) |

## Index name with a capital letter

`btool` showed the forwarder using `index = Sysmon`, which doesn't match the lowercase `sysmon` index on the server.

![btool output showing index = Sysmon](evidence/troubleshooting-btool-index-capital-S.png)
