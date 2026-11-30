# Configuration notes

How the lab was set up, so the detections in the [write-up](../README.md) can be reproduced. These are notes, not a full install guide. Everything ran on isolated VirtualBox VMs with lab-only addresses.

## Topology

| VM | Role | Address |
|---|---|---|
| Wazuh 4.14.6 (official OVA) | Manager, indexer and dashboard | 192.168.56.110 |
| Windows 10 Pro | Monitored endpoint, Wazuh agent `WindowsVM` (ID 001) | 192.168.56.120 |
| Kali Linux | Attacker for the remote RDP brute force | 192.168.56.106 |

All three sit on a VirtualBox **host-only** network. The Windows VM's NAT adapter was unplugged before any attack, so nothing could reach the real LAN or the internet during testing.

## Endpoint telemetry

1. Install [Sysmon](https://learn.microsoft.com/sysinternals/downloads/sysmon) with the [SwiftOnSecurity config](https://github.com/SwiftOnSecurity/sysmon-config):

   ```powershell
   sysmon64.exe -accepteula -i sysmonconfig-export.xml
   ```

2. Make sure the Wazuh agent forwards the Sysmon channel. In this lab it did **not** by default, so this block was added to the agent's `ossec.conf` (or to the agent group's shared config in the dashboard), followed by an agent restart:

   ```xml
   <localfile>
     <location>Microsoft-Windows-Sysmon/Operational</location>
     <log_format>eventchannel</log_format>
   </localfile>
   ```

3. Confirm the pipeline end to end before attacking: generate a benign event, such as starting `notepad.exe`, and check that a Sysmon Event ID 1 for it shows up in Threat Hunting.

## Deploying the custom rules

1. Append the contents of the files in [`rules/`](../rules/) to `/var/ossec/etc/rules/local_rules.xml` on the manager.
2. Optionally test a sample event with `sudo /var/ossec/bin/wazuh-logtest`.
3. Restart the manager: `sudo systemctl restart wazuh-manager`.

## Enabling LSASS access logging (needed for rule 100110)

Rule 100110 matches Sysmon **Event ID 10 (ProcessAccess)** against `lsass.exe`. The SwiftOnSecurity config does not emit Event ID 10 for LSASS, so the rule is staged but has not fired yet. To produce the telemetry, add an include rule like this one to the Sysmon config's `EventFiltering` section and reload Sysmon with `sysmon64.exe -c sysmonconfig-export.xml`:

```xml
<RuleGroup name="" groupRelation="or">
  <ProcessAccess onmatch="include">
    <TargetImage condition="is">C:\Windows\system32\lsass.exe</TargetImage>
  </ProcessAccess>
</RuleGroup>
```

This change has not been tested in the lab yet. Expect some benign LSASS access from security tooling, which may need tuning out.

## Lab-only settings for the remote brute force

To let Hydra's RDP attempts reach the Windows logon subsystem, **Network Level Authentication was turned off** and the **host firewall was disabled** for the test. VirtualBox classifies the host-only network as Public, which otherwise blocks inbound RDP. Both settings were for the isolated lab only. In production, NLA plus MFA would stop this attack before a failed logon (Event 4625) is ever written.

## Gotcha: the Wazuh OVA disk fills up

The vulnerability-detection module downloads a CVE database of about 20 GB, and the OVA's disk is only 25 GB. When the disk filled, `wazuh-indexer` and `wazuh-manager` failed at boot and the dashboard went blank. The fix was to clear `/var/ossec/queue/vd_updater/tmp` and `/var/ossec/queue/vd/feed`, then set `<enabled>no</enabled>` inside `<vulnerability-detection>` in `/var/ossec/etc/ossec.conf`. This lab's scenarios don't need vulnerability detection.
