# Elucetic V3

A security centre that runs on this PC: it collects logs, finds attacks, checks
devices and handles incidents and evidence. Nothing in this folder comes from an older Elucetic.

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
| `Elucetic Vault` | Passwords and keys, encrypted | `vault` |
| `Elucetic Console` | Serial console for switches and routers | `console-logs` |
| `Elucetic Collect` | Collects evidence from a Windows PC | |
| `Elucetic Launcher` | Source of `Elucetic.exe` | |

Every app has a README with what it does, its limits and how to build it. The code of the Windows programs is in their `source` folder.

- **Offense** (scanning) isn't in here. To add it later, put its folder `Elucetic Offense` beside the others and start Elucetic again.
- **Updates** are off: the releases on GitHub are older than this.

## First steps

1. Settings, People: add yourself and turn on sign-in.
2. Detection rules, Sigma rules, **Turn it on**: Windows then writes down which programs start, which most rules need.
3. If you want: Automation, Blocking. Settings, Other computers. Add a device.

## Not tested yet

A real cloud account, agent updates on Windows, and a macOS computer.
