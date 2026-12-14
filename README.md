# SOC Home Lab: Splunk + Sysmon + Atomic Red Team

> **Status: in progress.** The lab is built and logs are flowing. 1 of 6 planned MITRE ATT&CK techniques has been simulated, investigated and turned into a detection. The incident report and the remaining techniques are still to come.

A home lab for practicing SOC detection work: simulating attacker techniques on an isolated Windows endpoint, collecting the activity with Sysmon, forwarding it to a Splunk SIEM, and investigating and writing detections from an analyst workstation.

## Architecture

```
 1. ATTACK            2. RECORD          3. SHIP               4. STORE & SEARCH       5. INVESTIGATE
 WIN11-LAB            Sysmon (on         Universal Forwarder   SPLUNK-SIEM             Laptop browser
 Atomic Red Team  --> WIN11-LAB)     --> (on WIN11-LAB)    --> Splunk indexes the  --> Splunk Web, port 8000
 runs a technique     logs what          sends logs over        logs (sysmon,           search, build
                      happened           the lab network        wineventlog)            detections
                                         to port 9997
```

| Component | Details |
| --- | --- |
| Host | Dell Latitude 5411 (i5-10400H, 32 GB RAM), Windows 11 Pro, VirtualBox 7.2 (Type 2 hypervisor) |
| WIN11-LAB (endpoint) | Windows 11 Pro VM, Sysmon with the SwiftOnSecurity config, Splunk Universal Forwarder, PowerShell Script Block Logging |
| SPLUNK-SIEM (server) | Ubuntu Server 24.04 LTS VM, static IP on the lab network, Splunk Enterprise 10.6, managed over SSH |
| Lab network | VirtualBox host-only network 192.168.56.0/24 for lab traffic; NAT used only temporarily for downloads |

## Containment

Attack simulations only run after a containment checklist passes:

- NAT adapter disconnected; shared clipboard, drag-and-drop, shared folders and USB pass-through disabled
- Isolation verified from inside the endpoint: internet (`ping 8.8.8.8`), home router and outside DNS all fail; the SIEM (`192.168.56.10`) and its forwarder port (`9997`) stay reachable
- Snapshot taken immediately before each test

| Internet and home router unreachable | Outside DNS blocked | SIEM still reachable on port 9997 |
| --- | --- | --- |
| ![Isolation: ping 8.8.8.8 and home router fail](evidence/01-isolation-ping-internet-and-router-blocked.png) | ![Isolation: DNS lookup times out](evidence/03-isolation-dns-blocked.png) | ![Isolation: Splunk reachable, TcpTestSucceeded True](evidence/02-isolation-splunk-reachable-port-9997.png) |

## Log pipeline

- **Sources:** Sysmon/Operational (index `sysmon`); Security, System, Application and PowerShell/Operational (index `wineventlog`)
- **Forwarder config:** [`configs/inputs.conf`](configs/inputs.conf)
- **Parsing:** Splunk Add-on for Sysmon, with the Sysmon input's `source` set to `XmlWinEventLog:Microsoft-Windows-Sysmon/Operational` so the add-on applies
- **Least privilege:** Splunk runs under a dedicated `splunk` user on Ubuntu; the forwarder runs as a Windows virtual account, granted Sysmon log access through the Event Log Readers group instead of running as SYSTEM

## Techniques

| # | Technique | Tactic | Status |
| --- | --- | --- | --- |
| 1 | T1053.005 Scheduled Task | Persistence | Simulated, investigated, detection written |
| 2 | T1547.001 Registry Run Key | Persistence | Planned |
| 3 | T1136.001 Create local account | Persistence | Planned |
| 4 | T1082 / T1087 Discovery burst | Discovery | Planned |
| 5 | T1059.001 Encoded PowerShell | Execution | Planned |
| 6 | T1003.001 LSASS credential dump | Credential Access | Planned |

### 1. T1053.005 Scheduled Task (Atomic Red Team test 1)

**Process tree found in Splunk (Sysmon Event ID 1):**

```
powershell.exe -> cmd.exe -> schtasks.exe  /create /tn "T1053_005_OnLogon"   /sc onlogon /tr "cmd.exe /c calc.exe"
                          -> schtasks.exe  /create /tn "T1053_005_OnStartup" /sc onstart /ru system /tr "cmd.exe /c calc.exe"
```

![Splunk results: two schtasks /create events from T1053.005 test 1](evidence/05-splunk-T1053.005-schtasks-detection.png)

- **Assessment:** persistence via scheduled tasks. The OnStartup task is the higher-severity finding because it runs as SYSTEM at every boot.
- **Detection:** [`detections/T1053.005_schtasks_persistence.spl`](detections/T1053.005_schtasks_persistence.spl), saved as an hourly Splunk alert. Over 24 hours it returned only the 2 true positives.
- **Cleanup:** removed with the test's cleanup command and verified with `Get-ScheduledTask`.

## Troubleshooting

Getting the pipeline working involved real debugging: an index name with a capital letter, a least-privilege permission gap, a parser label mismatch, clock drift after a snapshot restore, and a typosquatted URL blocked by Defender. See [`troubleshooting.md`](troubleshooting.md).

## Tools used

- [Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon) with the [SwiftOnSecurity sysmon-config](https://github.com/SwiftOnSecurity/sysmon-config)
- [Splunk Enterprise and Universal Forwarder](https://www.splunk.com/)
- [Atomic Red Team](https://github.com/redcanaryco/atomic-red-team) and [Invoke-AtomicRedTeam](https://github.com/redcanaryco/invoke-atomicredteam) by Red Canary
- VirtualBox, Ubuntu Server 24.04 LTS, Windows 11 Pro
