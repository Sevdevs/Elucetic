# Elucetic V3

A free security centre that runs on your own PC: it collects logs, finds attacks, checks
devices, and handles incidents and evidence. One sign-in, one menu, and everybody sees
only what their job includes.

- **3,023 detection rules** (open Sigma format), plus your own in KQL, the language of Microsoft Sentinel
- **Windows, Linux, firewalls and switches, web servers, and cloud accounts** (AWS, Microsoft, Google Cloud, Okta, GitHub)
- **Known weaknesses** in Windows, common programs and Linux packages, and **129 device checks** sorted by ISO 27001, PCI DSS, CIS, NIST and POPIA
- **Incidents** with guided steps, **forensics** on memory and disks, an encrypted **vault**, and a serial **console**

## Get it

```
git clone https://github.com/Sevdevs/Elucetic.git
```

You need Windows 10 or 11, and Docker Desktop for Forensics and Offense. V3 has no release yet: what is under Releases is version 2.

**Start:** double-click `Elucetic.exe`. The browser opens http://127.0.0.1:8760.
**Stop:** Settings, General, **Stop Elucetic**.

Only one Elucetic can run at a time, because they use the same ports: stop the other one first.
The first start builds Forensics in Docker, which takes some minutes.

| Folder | What it is | What it keeps there |
|---|---|---|
| `Elucetic Home` | The start page, people, sign-in and settings | accounts, settings |
| `Elucetic Watch` | Devices, logs, alerts, weaknesses, device checks, compliance, blocking, cloud accounts | `watch-data` |
| `Elucetic Respond` | Incidents, from alert to report | `respond-data` |
| `Elucetic Forensics` | Cases, evidence and memory analysis (Docker) | `evidence-inbox`, and Docker storage named `elucetic-v3_forensics` |
| `Elucetic Offense` | Authorised penetration testing: scope, scans, findings, reports (Docker) | Docker storage named `elucetic-v3_offense` |
| `Elucetic Vault` | Passwords and keys, encrypted | `vault` |
| `Elucetic Console` | Serial console for switches and routers | `console-logs` |
| `Elucetic Collect` | Collects evidence from a Windows PC | |
| `Elucetic Launcher` | Source of `Elucetic.exe` | |

Every app has a README with what it does, its limits and how to build it. The code of the Windows programs is in their `source` folder.

- Every app is its own folder: leave one out and the menu leaves it out too.
- V3 keeps its Docker storage under its own name, so cases and scans of version 2 don't show in it. Keep version 2 until you have finished with them.

## First steps

1. Settings, People: add yourself and turn on sign-in.
2. Detection rules, Sigma rules, **Turn it on**: Windows then writes down which programs start, which most rules need.
3. If you want: Automation, Blocking. Settings, Other computers. Add a device.

## Not tested yet

Blocking and "who changed a file" on a real Windows PC, a real cloud account, and the agent on a real second Windows PC.

## Safety

- Every page listens on 127.0.0.1 only. Opening Elucetic to other computers, receiving logs from the network and blocking are all off until you turn them on.
- Agents only read. Forensics never changes evidence. Offense refuses anything outside the scope of an active engagement.
- Only scan and watch what is yours, or what you have permission for.
