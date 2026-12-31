# Elucetic Watch

Collects the logs of your devices in one place, checks every line for signs of an
attack, and shows alerts with what happened and what to check first. It only
watches, unless you turn on **Blocking**. Part of the Elucetic Platform;
`Elucetic.exe` starts it in the background, and it opens at http://127.0.0.1:8795/.

## What it watches

| Device | How | Notes |
|---|---|---|
| This Windows PC | Its event logs: Security, System, Application, PowerShell, Microsoft Defender, Sysmon if it is there, and some twenty others for the Sigma rules | The Security log needs a one-time permission (Event Log Readers group), asked for on the Overview |
| Other Windows PCs and servers | The Elucetic agent, installed with one command from **Add a device** | Windows 10, Windows Server 2016 or newer, x64. The same event logs as this PC |
| Linux computers | The Elucetic agent, installed with one command from **Add a device** | systemd, or OpenRC as on Alpine; x86-64 or ARM64. Without systemd the agent reads /var/log/messages, which doesn't say who wrote a line. Alpine needs `apk add curl` first, and has no blocking |
| Firewalls, routers, switches, NAS | Their own syslog setting, port 514 (UDP or TCP) | Understands Cisco, MikroTik, Synology, Fortinet-style, dropbear, pfSense/OPNsense and Linux firewall messages; anything else is kept and searchable |

## Rules

30 rules (`rules.go`), each with its MITRE ATT&CK technique: password guessing (fast, slow or
from many addresses), a login after many failures, many accounts tried, port scans, cleared logs, logging or protection
turned off, new accounts, administrators, services and scheduled jobs, suspicious
PowerShell and commands, malware, failed and risky sudo, direct root logins, changed
system files, new open ports, safe settings that were undone, serious known weaknesses, and devices that go silent, and somebody searching a web server for holes. Switch them on and off under **Rules**; mute a
false alarm when you close it. **Run a practice attack** sends made-up log lines through
the same rules, to see it work.

## Sigma rules

3,023 rules in the open Sigma format come with Watch (`sigma/rules.gz`): every rule of SigmaHQ's release
of 9 July 2026 that is about a log Watch reads. The high and critical ones are on, except six that ordinary
devices set off by themselves (`noisy` in `sigmarules.go`). **Rules > Sigma rules** has a switch for each one, for all
medium ones, and shows which logs each device gives them.

- **Add a rule** takes the text of any Sigma rule. Watch refuses what it can't use, and says why: rules that count over
  time, correlations, and logs it doesn't read (proxies, for example).
- Most rules look at programs that start. Windows only writes that down when it is told to: **Turn it on** does that
  for this PC after Windows' own question (process creation auditing with command lines, PowerShell script block logging,
  new scheduled tasks, and 128 MB for the Security log). With Sysmon installed, Watch reads that too.
- For another Windows PC it is a tick in **Add a device**, on by default. Later: `elucetic-agent.exe record-on` as administrator.
  `record-off`, or removing the agent, puts back what was there before.
- The logs are followed by Windows' own event numbers, not by the time: setting the clock forward hides nothing.
  Clearing a log or deleting its file doesn't either.
- An event that is only read for these rules is kept only when a rule finds something in it.
- When a rule needs a field that the log doesn't have, its exceptions can't be checked. Then it stays quiet.
- One event gives one alert, from the most serious rule; the log line names the others. If one of Watch's own rules
  found it as well, only something more serious is added.
- The rules are shared under the Detection Rule License 1.1 (`source/sigma/LICENSE.txt`); each names who wrote it.

Tested with SigmaHQ's own recordings of attacks: 430 of the 432 that have a rule here are found by it (the other two
recordings don't hold what their rule looks for). On 2.67 million events of three ordinary Windows PCs, the rules that are on gave five alerts.

To take over a newer release: `go run ./sigma/make sigma/rules.gz <unpacked sigma_all_rules.zip> <name>`, then run the
tests in `sigma/real_test.go` and `sigma_test.go` with SIGMA_DIR, SIGMA_ATTACKS and SIGMA_EVENTS set.

## Files, and what starts by itself

On this PC and on Windows PCs with the agent:

- **What starts by itself**, once a minute: the Run and RunOnce settings, the Startup folders, Winlogon, debuggers set on other programs,
  AppInit, sign-in packages, printer monitors, PowerShell profiles and group policy scripts. Also the hosts file, and whether
  a program of the sign-in screen was replaced by a command window. A new one raises an alert: high for scripts, temporary folders and the settings that programs hardly ever touch.
  An update that only changes a version number doesn't. Services and scheduled tasks come from Windows' own logs.
- **Folders you choose** (Settings, **Folders to watch**): every five seconds for small folders, and up to a minute apart for ones that take long to go through. It tells of added, changed and deleted files, 20,000 at most in 20 folders; a file that keeps changing once a minute. More than
  25 changes within a minute become one alert, high from 100 or when the new files all have the same new ending, as with ransomware.
- **On other computers**, Windows or Linux, too: the same settings, for one device or for every Windows or Linux device with the agent (0.20.0 or later). It hears of
  a change within a minute. `folders.txt` beside the agent's settings (`data` in the agent's folder, or `/var/lib/elucetic-agent`), one folder a line, still works and is added to
  that. All an agent takes over the network is this list and its own signed updates, and it only sees folders that its limited account may read.
  The agent also can't see the settings of the people who sign in there, only those for the whole PC.
- **Who made the change:** on this PC, Settings, Folders to watch, **Turn it on** (Windows asks). It uses Windows' own file auditing on those folders only.
  On other Windows PCs `elucetic-agent.exe who-on` (as administrator), on Linux `sudo /opt/elucetic-agent/elucetic-agent who-on` (it needs auditd; `-programs` also records which
  programs start). `who-off` undoes it, and puts Windows' audit setting and the size of the Security log back as they were. The name and the program are then in the change and its alert.
- Something that is made and removed between two looks is missed.
- **PowerShell** writes the whole text of its own modules to the log each time one is loaded. Watch keeps one line for each of those, not the text. Everything else that runs is kept in full.

## Programs on Linux, web servers and cloud logs

- **Linux programs:** the agent reads which programs start from the audit log or the journal, if the computer writes that down
  (a rule for `execve` in auditd). Sigma's Linux rules look at those.
- **Web servers:** the agent finds the usual logs of nginx, Apache and IIS by itself. An attack the server refused is at most medium.
- **Other log files:** on this PC under Settings, **Log files**; elsewhere in `logs.txt` beside the agent's settings, one path a line. Text lines are
  kept and searchable. JSON of AWS CloudTrail, Azure, Microsoft 365, Google Cloud, Okta and GitHub is recognised for the Sigma rules.

## Cloud accounts

**Devices > Add a device > Cloud account** has Watch fetch the audit log itself, every five minutes: AWS (CloudTrail's management events), Microsoft
Entra ID (sign-ins need P1 or P2), Azure's activity log, Microsoft 365, Google Cloud, Okta, and GitHub (Enterprise Cloud only). The page says which key to make; one that may only read is enough.

- A key is tried before it is kept. It is encrypted by Windows for this user on this PC (`clouds.bin`), is sent only to that service's own address, and the page never gets it back.
  Removing the device deletes the key here; delete it at the service as well.
- Services are late sometimes, so Watch looks back every time and leaves out what it already has. After being off it reads back seven days at most.
- Failed sign-ins count for the rules about password guessing. An account that can't be read for half an hour raises an alert.
- Adding Microsoft 365 asks Microsoft to start its audit feed for that app. That is the only thing Watch ever changes at a service.
- Written after each service's documentation and tested with stand-ins for them, not with real accounts yet.

## Elucetic's own sign-in page

Watch reads Elucetic's own record as well: who signs in to Elucetic, from which computer, and who tries. Five wrong tries from one other computer within an hour, or ten within a day, are a serious alert, and that computer is blocked when blocking by itself is on.

An alert says who an address on this network is, as far as the maker of its network card tells. A router or Wi-Fi mesh that makes a network of its own hides the devices behind it: all of them seem to come from its one address.

## Threat lists

**Threat lists** compares what happens here with what others have seen doing harm. The lists are fetched once a day; nothing about this network leaves it.

- **Networks run by criminals** (Spamhaus DROP), **Addresses that attack** (IPsum, on three or more lists) and **Bad sites** (HaGeZi's Threat Intelligence Feeds) are on.
  **Malware files** (collected for the most part from abuse.ch) is off until somebody turns it on: abuse.ch's data is free for use that isn't commercial.
- **Your own:** addresses, networks, sites and file fingerprints that are always reported, and ones that never are.
- What is compared: every log line (who logs in, what a firewall lets out, name servers such as dnsmasq, Pi-hole, unbound and BIND, and Sysmon), this PC's own connections every
  ten seconds, the names this PC looks up, and new files in watched folders on every device.
- A login from a known attacker and a known malware file are critical. Contact with such a network is high, with the other two lists medium. An address that only
  knocks is no alert; the log line has `threat`, so it can be searched.
- What it doesn't see: names that a browser looks up with its own secure DNS, and the connections of other computers, unless a firewall, name server or Sysmon there writes them down.
- Each list has more than one place it can come from where its author keeps copies.
- A new list only takes the place of the old one when it is the right kind and not much shorter. A few names that everybody uses, such as microsoft.com, are never reported because of a public list.

## Compliance

**Compliance** sorts the device checks by the points of ISO 27001, PCI DSS, CIS Controls, NIST CSF and POPIA, and prints a report. It shows
what these checks can show, for the devices Watch knows. It is no audit and no certificate; most points of a standard are about people and paper.

## Blocking

Off until an administrator turns it on, twice: in Watch (**Automation**) and on each device that should block.

- This PC: a button in Automation; Windows asks. Other computers: `elucetic-agent guard-on`, as administrator or root.
- The guard is a small program apart from the agent. It can do one thing: refuse addresses in the firewall (Windows Firewall, nftables or
  iptables), for a limited time. `guard-off` removes everything it did.
- A block is in place within seconds: about two on this PC, about ten on a computer with the agent.
- Never blocked: this PC, the router, Watch, other devices of yours, and what you list. Addresses inside your network only if you say so.
- By itself it blocks only after rules that are sure about the address: password guessing, a login after it, and searching a web server.
  An alert also has a button to block by hand. **Automation** shows what is blocked, until when, and can end it.

## How many devices

Tested with 1,000 made-up devices that sent 5,000 events a second together, on two processor cores that also ran the made-up
devices: nothing was lost, 290 MB of memory, pages in under 0.02 seconds. Around 500 is comfortable there. Real devices send
far less, but look at the space: at that pace the standard 5 GB of logs was full in about an hour, and the oldest days are deleted then.

## Device checks

Once an hour Watch looks at this PC, and the agent at its own computer: settings that matter
for security (129 checks, on Windows and Linux together, some only in the strict set), the TCP ports that are open and the installed
software. **Device checks** shows what isn't in order, why it matters and how to put it right.
Nothing is changed for you.

- A setting that can't be read is shown as "could not be checked", never as safe. Watch runs
  without administrator rights, so on Windows some usually are.
- **Accept the risk** records who decided, and why. It needs a senior analyst.
- A new open port, or a setting that was safe and isn't any more, raises an alert. The first
  look at a device is the starting point and raises none.
- In Search: `DeviceTvmSoftwareInventory`, `DeviceTvmSecureConfigurationAssessment` (the names
  Microsoft Defender uses) and `DeviceOpenPorts`. They hold how things are now, not history.
- Not there yet: UDP ports, and on other Windows PCs
  the programs that one user installed only for themselves.

The checks are in `source/checks.go`. Agents from before 0.8.0 have to be installed again to send this.

## Weaknesses

Compares Windows itself and about 150 common programs on Windows PCs with the US National Vulnerability
Database, and says which version to update to. What attackers are known to use (CISA's list) comes first and
raises a high alert; what is rated 9 or more raises a medium one, once.

- The whole public list is downloaded once a day from nvd.nist.gov and compared here, so what is installed is
  never sent anywhere. Every part is checked against NVD's checksum. A list comes with Watch, so it also works
  without the internet. After more than a week without an update everything is fetched again.
- Which program belongs to which entry is in `source/weak/programs.json`, looked up by hand. Anything else is
  shown as not checked, never as safe. So is a program whose version in Windows can't be compared, such as Steam.
- Where NVD hasn't looked at a weakness yet, the maker's own statement counts. Entries without an end ("every
  version") are left out: they nearly always mean that nobody filled it in.
- In Search: `DeviceTvmSoftwareVulnerabilities`.
- **Linux:** packages of Ubuntu (20.04, 22.04, 24.04, 25.10, 26.04; the list comes with Watch) and Debian (its list is fetched
  when the first Debian device is there) are compared with what the makers of the distribution say. Fixes that need Ubuntu Pro are
  not promised as an ordinary update.
- Red Hat Enterprise Linux, Rocky, Alma, SUSE Linux Enterprise, openSUSE and Alpine: the list of that release is fetched within ten minutes after the first such device
  is there (from osv.dev and Alpine). Until then the page says that nothing was compared. How serious a weakness is comes from the notice as a whole there, and Alpine doesn't say it at all.
- Not there yet: Fedora, CentOS Stream, Oracle and Amazon Linux; Microsoft Office, Java, SQL Server.

To make the list anew: `go run ./weak/make weak/list.gz <files of the database>`, and set the date in `weak/list.json`.

## Map

**Map** draws the devices on this PC's own network, names them where it can, and raises an
alert when a new one joins or when a device pretends to be the router. It asks every address
"who has this address?" (ARP) every five minutes; it tries no ports and no passwords. It only
runs on networks you have said are yours. Networks are told apart by their router's hardware
address. Makers of network cards come from the IEEE's public list, by way of the BSD-licensed
oui-data package (`makers-LICENSE.txt`).

**Open in Respond** in an alert hands it to Elucetic Respond. Alerts about the same device
within a day go into the same incident.

## Search (KQL)

**Search** takes KQL, the Kusto Query Language that Microsoft Sentinel uses. The tables carry
the names and columns Sentinel has for the same kind of log: SecurityEvent, Event, Syslog,
SigninLogs, CommonSecurityLog, DeviceProcessEvents, SecurityAlert, Heartbeat, and WatchLogs with
every line as Watch keeps it. Not every column of the real tables is there, and SigninLogs has the
logins of your own devices, not of Entra ID.

The engine is `source/kql`, written for Watch. It has where, project (and -away, -keep, -rename,
-reorder), extend, summarize, count, top, sort, take, distinct, join, lookup, union, search, parse,
mv-expand, render, let, print, range and datatable, more than 80 functions and 20 aggregates. It
doesn't have functions made with let, make-series, prev/next, or plugins; it says so when you use
them. Times you write are UTC, as in Sentinel; the page shows them in your own time. A search
may take 30 seconds and hold 400,000 rows.

## Your own rules, automation, dashboards

- **Rules > Your own rules**: a saved search that runs by itself (every minute to every day)
  and raises an alert for each row, or one for all. The same rows don't raise it twice, and an
  alert you closed only comes back for something newer.
- **Automation**: when an alert comes in, show a Windows notification, open an incident in
  Respond and give it to somebody, change how serious it is, or close it.
- **Dashboards**: tiles made from searches.
- **Notifications**: high and critical alerts by default (Settings). Alerts within a few
  seconds share one.
- What people may do depends on their job, set in Elucetic Home.

## Messages when you aren't here

Settings, **Messages when you aren't here**: serious alerts go to email, Discord, Slack, Teams, or as JSON to an address of your own. You choose how serious. The first message
goes out within seconds, then at most one every ten minutes with what is new since. A message that can't be sent waits and is tried again. Watch sends a test message first and keeps
the channel only when that works. The link or the mail password is encrypted, stays on this PC, isn't shown again, and never appears in a log.

A message holds the title of the alert, the device and the time, so whoever runs that service can read those. The log lines stay here.

## Safety

- The page listens on 127.0.0.1 only, with the same token and checks as the other apps.
- The ports for other devices are closed until **Settings > Let other devices send their
  logs here** is on. Only private addresses are answered, and a device's logs are kept only
  after you add it.
- Agents connect over TLS. The install command holds the hash of Watch's key, so the
  agent trusts this Watch and no other. A one-time code (30 minutes) gives each
  device its own key; Watch keeps only that key's hash.
- The agent runs as its own user without any rights but reading logs, and takes no
  commands but two: a newer version of itself (see Updating the agents), and the list of blocked addresses, which does nothing unless the guard was turned on there. On Windows that is the service account `NT SERVICE\EluceticAgent`: a member of
  Event Log Readers, no administrator, with its special rights taken away. Its folder is
  `C:\Program Files\Elucetic Agent`; only Windows, administrators and the agent can read its key.
- Agents come to port 8796. Windows sometimes keeps that port for Hyper-V or Docker; as long as no agent
  was added yet, Watch then takes another one and remembers it.
- On Linux any user can write a log line that claims to be from sshd or sudo. The journal
  records who wrote it, and only root's lines count for the rules.
- One device can't push out the others. The first 8 MB a day of every device always fit; a device that sends far more than
  the rest is cut off for the day, and Watch raises an alert about it. More than 200 open alerts of one rule on one device
  become one line that says how many more. One address gets 40 connections at a time.
- A search gets half a minute at most and never takes the place of the rules, however heavy it is.
- Syslog is neither encrypted nor signed: use it on networks you trust.

Data is in `watch-data`: `events/` (a file per day, 30 days or 5 GB by default),
`watch.json` (devices, alerts, settings) and `watch-key.pem` (Watch's private key).
Keep that folder out of git and releases.

## Updating the agents

**Devices** shows which version each agent has, with **Update** and **Update all**. An update runs with full rights on
every device, so Watch isn't trusted with it:

- An agent only takes a version that is signed with the Elucetic release key, newer than itself, and whole. The signature is
  over `source/dist/agents.txt`, the list of this version's agents. Whoever breaks into Watch can't make one.
- The agent checks and fetches it, but has no right to install it. A small part of its own does that (the service
  `EluceticAgentUpdate`, on Linux `elucetic-agent-update.path`), after checking everything again.
- It takes the old agent back when the new one doesn't get through to Watch within three minutes.
- With **Update all**, one device of each kind goes first. If that goes wrong, the others don't get it.
- Agents from before 0.19.0 have to be added again once. `elucetic-agent.exe updates-off` as administrator turns it off for a PC.

To release: build (below), then sign the list on the computer with the release key:
`python release/sign.py agents.txt <key file>`, and put `agents.txt.sig` in the folder of EluceticWatch.exe.

## Build

The code is in `source/`. Run these there:

    python3 "../../Elucetic Launcher/make_resources.py" 0.20.1 --product "Elucetic Agent" --filename elucetic-agent.exe --description "Elucetic Agent: sends this PC's logs to Elucetic Watch" --out agent
    for t in linux-amd64 linux-arm64 windows-amd64; do GOOS=${t%-*} GOARCH=${t#*-} CGO_ENABLED=0 go build -trimpath -buildvcs=false -ldflags "-s -w -X main.version=0.20.1" -o agent-$t ./agent && gzip -9nc agent-$t > dist/elucetic-agent-$t.gz; rm agent-$t; done
    go run ./update/make 0.20.1
    python3 "../../Elucetic Launcher/make_resources.py" 0.20.1 --product "Elucetic Watch" --filename EluceticWatch.exe --description "Elucetic Watch: devices, logs and alerts" --out .
    go test ./...
    GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -buildvcs=false -ldflags "-s -w -X main.version=0.20.1" -o ../EluceticWatch.exe .

`go run . -data /tmp/watch -syslog 5514` serves the same app on Linux.

The bars at the top, colours, icons and fonts in `source/shell/` are shared by every Elucetic app. Change them in
`Elucetic Home/site/shell` and copy them here; `go test` fails if the copies differ.

**Sign-in.** When it is on (Home, Settings, People), `source/gate.go` stands before every page and call. It asks Home
who sent the request, and sends strangers to the sign-in page. If Home doesn't answer, the app stays locked. The same
file is in Watch, Respond, Console and Vault; a test fails if a copy differs.
