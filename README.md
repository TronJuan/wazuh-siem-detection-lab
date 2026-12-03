# Home SIEM Lab: Investigation Write-Up

**Project page:** [wazuh-siem-detection-lab.vercel.app](https://wazuh-siem-detection-lab.vercel.app) · **In this repo:** [custom detection rules](rules/) · [configuration notes](config/README.md) · [screenshots](screenshots/)

> **Summary:** I stood up a Wazuh SIEM, instrumented a Windows 10 endpoint with Sysmon, and executed three distinct attack techniques against it: credential dumping, scheduled-task persistence, and brute force. Each was detected, triaged like a real alert, and mapped to MITRE ATT&CK and Essential Eight controls. One technique (persistence) was invisible to the out-of-the-box ruleset, so I **authored a custom detection rule** to catch it.

![Wazuh agent overview for the monitored Windows 10 endpoint](screenshots/00-agent-overview.png)
*The monitored Windows 10 endpoint in Wazuh, with the MITRE ATT&CK tactics seen during testing.*

---

## Lab environment

| Component | Detail |
|---|---|
| SIEM | Wazuh 4.14.6 (official OVA: manager + indexer + dashboard) |
| Manager IP | 192.168.56.110 (host-only lab network) |
| Endpoint | Windows 10 Pro, agent `WindowsVM` (ID 001), 192.168.56.120 |
| Attacker | Kali Linux, 192.168.56.106 (used for the remote RDP brute force in Scenario C) |
| Telemetry | Sysmon with SwiftOnSecurity config + Windows Security event channel |
| Isolation | VirtualBox host-only network; no path to the real LAN during attacks |
| Custom detection | Rule 100100 (scheduled-task persistence), authored in `local_rules.xml`; see [`rules/`](rules/) |

All three attacks were run from the endpoint (or, for brute force, against it), with the SIEM observing via the Wazuh agent. Default credentials and lab-only IPs are used throughout; nothing here is production data. Setup details are in the [configuration notes](config/README.md).

---

## Scenario A — Credential Dumping (mimikatz)

**Tactic:** Credential Access · **Techniques:** T1003 (OS Credential Dumping), T1105 (Ingress Tool Transfer)

### What I did
Downloaded mimikatz to `C:\Users\Wazuh Test\Desktop\Tools\mimikatz` via PowerShell (Chrome's Safe Browsing blocked the direct download, so I pulled it with `Invoke-WebRequest` into a Defender-excluded folder), extracted it, and ran:
```
privilege::debug
sekurlsa::logonpasswords
```

### What fired
| Rule | Level | Description | MITRE |
|---|---|---|---|
| 92213 | **15** | Executable file dropped in folder commonly used by malware | — |
| 92203 | 6 | Executable file created by PowerShell: `...\mimikatz\x64\mimikatz.exe` (and `mimilib.dll`, `mimispool.dll`, `mimilove.exe`) | T1105 |

![Events view with the level-15 drop alert and the cluster of mimikatz file-creation alerts](screenshots/a1-mimikatz-alerts.png)
*The level-15 drop alert (92213) and the cluster of 92203 file-creation alerts for the mimikatz binaries.*

![Document details for rule 92203](screenshots/a2-rule-92203-details.png)
*Rule 92203 expanded: Sysmon Event ID 11 (FileCreate), the mimikatz DLL as the target file, written by `powershell.exe`, mapped to T1105.*

### Investigation
The level-15 alert ("dropped in folder commonly used by malware") was the strongest signal and the right place to start. Pivoting from it, I found a burst of Sysmon **Event ID 11 (FileCreate)** events at `23:53:01`, all written by `powershell.exe` into the same `Desktop\Tools\mimikatz` folder — the mimikatz executable and its DLLs landing on disk. The file hashes and names confirmed this was the real toolkit, not a false positive.

> [!WARNING]
> **Detection gap worth noting**
>
> These alerts caught the **tool being placed on disk** (T1105), not the **credential-dumping action itself** (T1003). The `sekurlsa::logonpasswords` call reads LSASS memory, which Sysmon *can* record as **Event ID 10 (ProcessAccess)** — but the SwiftOnSecurity Sysmon config used here does **not** log ProcessAccess for LSASS, so that telemetry was never generated (a Threat Hunting search for `data.win.system.eventID:10` returned zero results). I authored a custom rule ([100110](rules/100110-lsass-access-credential-dumping.xml), T1003.001) that matches a mimikatz-style LSASS access mask and staged it in `local_rules.xml`; it will fire once Sysmon's ProcessAccess logging for LSASS is enabled. The lesson is the sharper one: **detecting a technique needs both the right telemetry and the right rule** — a correct detection rule is useless if the sensor never emits the event.

### Timeline
- `23:52:37` — mimikatz written to a malware-associated folder (rule 92213, level 15)
- `23:53:01` — mimikatz binaries created on disk by PowerShell (rule 92203, T1105)
- (LSASS access executed; no indexed alert — see gap above)

### Impact
A successful credential dump yields plaintext passwords, NTLM hashes, and Kerberos tickets from memory — the foundation for lateral movement and privilege escalation across a network.

### Containment & response
Isolate the host from the network; kill the mimikatz process; rotate every credential that was logged on to the machine; remove the binaries; hunt for the same hashes elsewhere in the estate.

### Essential Eight mapping
- **Restrict administrative privileges** — mimikatz needs local admin / SeDebugPrivilege; least privilege blunts it.
- **Application control** — allow-listing would block the unsigned `mimikatz.exe` from executing at all.
- **Patch operating systems** — reduces the exploit paths used to gain the admin rights mimikatz needs.

---

## Scenario B — Persistence via Scheduled Task

**Tactic:** Persistence · **Technique:** T1053.005 (Scheduled Task)

### What I did
From an elevated PowerShell, created a SYSTEM-level task that re-runs at every logon:
```
schtasks /create /tn "UpdaterSvc2" /tr "C:\Windows\System32\calc.exe" /sc onlogon /ru SYSTEM
```
(`calc.exe` stands in for a payload — the point is detecting the *technique*.)

### What fired
| Rule | Level | Description | MITRE |
|---|---|---|---|
| **100100** (custom) | **12** | Persistence: scheduled task created via schtasks.exe | T1053.005 |

![Dashboard filtered on rule 100100](screenshots/b1-rule-100100-dashboard.png)
*Dashboard filtered on the custom rule: one alert, at level 12 or above.*

![Document details showing the full schtasks command line](screenshots/b2-rule-100100-commandline.png)
*The alert's event data: the full `schtasks /create` command line, launched from `powershell.exe` at high integrity.*

![Document details showing rule 100100, level 12 and T1053.005](screenshots/b3-rule-100100-mitre.png)
*The same alert: `rule.id 100100`, `rule.level 12`, `rule.mitre.id T1053.005`.*

### Investigation
This technique produced **no alert from the default ruleset** — the underlying Sysmon Event ID 1 (process creation) is scored at level 0 and never surfaces. I confirmed the telemetry was arriving (Sysmon was logging `schtasks.exe` with its full command line) but that no rule was acting on it, then **authored a custom rule** ([`rules/100100-scheduled-task-persistence.xml`](rules/100100-scheduled-task-persistence.xml)) matching Sysmon Event 1 where the image is `schtasks.exe` and the command line contains `/create`:

```xml
<rule id="100100" level="12">
  <if_group>sysmon_event1</if_group>
  <field name="win.eventdata.image">schtasks.exe</field>
  <field name="win.eventdata.commandLine" type="pcre2">(?i)/create</field>
  <description>Persistence: scheduled task created via schtasks.exe</description>
  <mitre><id>T1053.005</id></mitre>
</rule>
```

After reloading the manager and re-running the attack, the alert fired at level 12. The event confirmed the task was created by `powershell.exe` (parent), running as `DESKTOP-CHVTEAG\Wazuh Test`, and configured to execute as **SYSTEM** at logon — exactly the persistence pattern.

### Timeline
- `22:40:01` — scheduled task `UpdaterSvc2` created; custom rule 100100 fired (level 12)

### Impact
A task running as SYSTEM at every logon gives an attacker durable, high-privilege re-execution of their payload that survives reboots — a classic foothold.

### Containment & response
Delete the malicious task (`schtasks /delete /tn "UpdaterSvc2" /f`); inspect what it was set to run; audit all scheduled tasks on the host for other persistence; check whether the creating account was itself compromised.

### Essential Eight mapping
- **Restrict administrative privileges** — creating a SYSTEM task requires elevation.
- **Application control** — allow-listing stops the payload the task would launch.
- **User application hardening** — reduces the initial-access vectors that lead here.

---

## Scenario C — Brute Force (local and remote)

**Tactic:** Credential Access / Lateral Movement · **Techniques:** T1110 (Brute Force), T1021.001 (Remote Desktop Protocol), T1550.002 (Pass the Hash)

### What I did
Two variants:
1. **Local** — generated eight failed logons against the `Wazuh Test` account with wrong passwords, then a successful logon (the classic "many failures then a success" signature).
2. **Remote** — from a separate Kali attacker VM (`192.168.56.106`), ran `hydra` against the Windows endpoint's RDP service with a password list:
   ```bash
   hydra -t 1 -V -f -l "Wazuh Test" -P pw.txt rdp://192.168.56.120
   ```

### What fired
| Rule | Level | Description | MITRE |
|---|---|---|---|
| 60122 | 5 | Logon Failure — Unknown user or bad password (Event 4625) | — |
| **60204** | **10** | Multiple Windows Logon Failures (correlation, frequency 8) | T1110 |
| **92657** | 6 | Successful Remote Logon Detected — NTLM, possible pass-the-hash / RDP | T1550.002, T1078.002, T1021.001 |

**Local run**

![Events filtered on Event ID 4625 showing 60122 failures and the 60204 correlation alert](screenshots/c1-local-bruteforce-events.png)
*Failed logons (60122) and the correlation alert that fires after eight of them (60204, level 10).*

![A single 4625 event](screenshots/c2-event-4625-details.png)
*One of the underlying 4625 events: `logonType 2` (interactive), `subStatus 0xc000006a` (wrong password).*

![Rule 60204 details](screenshots/c3-rule-60204-details.png)
*The 60204 correlation alert: `rule.frequency 8`, mapped to T1110 Brute Force.*

**Remote run (Kali over RDP)**

![Successful logon from the Kali host](screenshots/c4-kali-rdp-logon.png)
*The successful logon from the attacker: `ipAddress 192.168.56.106`, `workstationName kali`, `logonType 3`, NTLM.*
*Note: `agent.ip` in this capture reads `192.168.56.107`, not the `192.168.56.120` listed in the lab table. `agent.ip` is the address the Wazuh manager recorded for the agent when the alert was raised; the endpoint (agent 001, `WindowsVM`) is the same host.*

![Rule 92657 details](screenshots/c5-rule-92657-details.png)
*Rule 92657: "Successful Remote Logon Detected … possible pass-the-hash attack … Verify that kali is allowed to perform RDP connections".*

### Investigation
A single 4625 (rule 60122) is routine noise — one bad password. The signal is the **correlation rule 60204**, which fires once Wazuh sees eight failures against the same host in a short window, recognising the *pattern* rather than a single event. Pivoting from it to the underlying 4625s confirmed they all targeted the `Wazuh Test` account.

The remote run was the more revealing one. The RDP attempts arrived from `192.168.56.106` with `workstationName: kali` and `logonType 3` (network) — unmistakably an external host, not local activity. When one credential succeeded, Wazuh raised **rule 92657**, flagging a successful remote NTLM logon as a *possible pass-the-hash / RDP lateral-movement* event and naming the source host. That single alert ties the brute force to its consequence: a remote attacker landing a valid session on the endpoint.

### Timeline (remote run)
- `01:43:28` — failed RDP logon from `192.168.56.106` (rule 60122, Event 4625)
- `01:43:31` — successful remote NTLM logon from `kali`; rule 92657 fired (possible pass-the-hash / RDP, Event 4624)
- `01:43:31` — session logoff (rule 60137)

### Impact
A successful brute force hands an attacker a valid account with no exploit required. Over RDP from a remote host, that's a foothold for interactive access and lateral movement — and the successful-NTLM-logon pattern Wazuh flagged (92657) is exactly what pass-the-hash and credential-reuse attacks look like in the logs.

### Containment & response
Lock or disable the targeted account; force a password reset; block the source IP; confirm an account-lockout policy; verify RDP exposure and whether NLA is enforced; if the remote success is confirmed malicious, treat the account and host as compromised and hunt for lateral movement.

### Essential Eight mapping
- **Multi-factor authentication** — the single most effective control; a guessed or stolen password is useless without the second factor, and it directly defeats the RDP success seen here.
- **Restrict administrative privileges** — limits the blast radius of a compromised account.

> [!NOTE]
> **Lab note**
>
> To let the remote RDP attempts reach the Windows logon subsystem, NLA was disabled and the host firewall dropped for the test (the host-only network is classified Public, which otherwise blocks inbound). In production, **NLA plus MFA** would stop this attack before a 4625 is ever written — which is itself the recommendation.

---

## Lessons learned

- **Default SIEM coverage has blind spots.** Two of the three techniques (persistence, and the LSASS access in credential dumping) generated telemetry that the base ruleset scored at level 0 and never surfaced. A SIEM is only as good as its detection content — **detection engineering is the real skill**, which is why I wrote a custom rule rather than relying on defaults.
- **Detecting the tool is not the same as detecting the technique.** mimikatz was caught because its *files* hit disk (T1105), not because it *read LSASS* (T1003). An attacker using a renamed or in-memory tool would have slipped past the file-based rules — the technique-level detection (Sysmon Event 10) is what actually matters.
- **Correlation beats single events.** One failed logon is noise; eight failures then a success is an incident. The brute-force detection worked because of a frequency-based correlation rule, not individual event matches.
- **Telemetry doesn't configure itself.** The Wazuh agent didn't forward the Sysmon channel by default — I had to add it explicitly before any Sysmon-based detection could work. Confirming the pipeline end-to-end is a prerequisite, not an afterthought.

## Next steps

- Enable Sysmon ProcessAccess logging for LSASS so rule 100110 can be validated against a live mimikatz run.
- Automate the response to these alerts with a SOAR playbook.
- Mitigations above map to the ASD [Essential Eight](https://www.cyber.gov.au/essential-eight).
