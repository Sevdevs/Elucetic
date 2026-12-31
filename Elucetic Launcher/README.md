# Elucetic Launcher

Source of `Elucetic.exe` (Go, standard library only).

Elucetic.exe sits in the Elucetic Platform folder and treats every subfolder that has an `elucetic-app.json` as an Elucetic app.

**Double-click:** starts the Elucetic control centre (`Elucetic.exe -agent`, in the background with no window) unless it is already running, and opens Elucetic Home in the browser straight away. The window closes by itself.

**The control centre** (`agent.go`, `agent_windows.go`, `main.go`):
1. Serves Elucetic Home on http://127.0.0.1:8760 (from `Elucetic Home/site`), the list of apps every app shows at its left edge, and the list of people (`people.go`).
2. Starts the native apps first (Console and Vault don't need Docker, so they are usable straight away). Then starts Docker Desktop if needed (and resumes it if paused), runs `docker compose up -d --build` for each Docker app, and starts each native app (`"kind": "native"`, such as Elucetic Console) in the background.
3. Checks every app's health every two seconds; Home shows each one as Starting, Online, Not running or Didn't start, with the reasons under Activity. It also logs to `Elucetic Home/logs/elucetic.log`.
4. **Stop Elucetic** in Home warns if Forensics is still working (hashing or analysing evidence), then stops the native apps and runs `docker compose down` for each Docker app (data volumes are kept), and the control centre ends. If an app is still being started (a Docker build, say), Stop waits for that step instead of running both at once.
5. **Start again** under a tile restarts one app that failed or stopped on its own, without restarting the rest.
6. **Collect** in Home: starts Elucetic Collect on this PC with the examiner's answers (Windows asks for administrator rights; the collection is saved into Forensics' evidence folder), or writes a collection kit to a USB drive (`kit.go`: Elucetic Collect, checked against the original by SHA-256, its answers in `collect-job.json`, and a `READ ME.txt`).

7. **Updates** (`update.go`, `update_windows.go`): about every six hours (and 20 seconds after starting) the control centre asks GitHub for the latest release of Sevdevs/Elucetic. Home then shows the new version and what changed, and the examiner chooses **Update now**, **Later** (asks again tomorrow) or **Stay on** the current version (not offered again until a newer one comes out). The ↻ button in Home turns automatic checks off or on, checks now, and installs a version that was skipped. Nothing is ever installed without that click, and nothing about the examiner or their cases is sent.

   Installing: the release's manifest must carry a valid Ed25519 signature from the Elucetic release key (its public half is built into Elucetic.exe), may only name Elucetic's program files (never cases, evidence, settings, logs or `.env`), and every file in the downloaded zip must match its size and SHA-256 in the manifest. Only then are the apps stopped; the files being replaced are copied to `Elucetic Home/updates/backup-<version>` first, and the new Elucetic.exe is started. If it doesn't answer within three minutes, the backup is put back and the previous version started again. If it starts but an app doesn't, Home offers **Go back**. Releases are made with `release/` at the top of the repository.

8. **Other computers** (`remote.go`): when an administrator opens it under Settings, every app also answers on its own port plus 1000, over TLS, for private addresses and signed-in people only. Its certificate comes from an authority made on this PC, whose key (`Elucetic Home/remote-key.pem`) can only vouch for this PC. Stopping, updating and collecting stay possible on this PC only. Off at first.

9. **Backup** (`backup.go`, `backup_forensics.go`): once a day everything that is yours goes into one encrypted file in a folder you choose: devices, alerts, incidents, the Vault (still locked with its own password), people, settings, and Forensics' database and key. Not in it: evidence files, and Watch's log lines unless you ask for them. Fourteen are kept. The PC only holds the public half of the key; opening one takes the recovery code that is shown once. A backup is also signed with a key that comes from that code, so Elucetic refuses one that somebody else made or changed. **Check** reads a backup to the end. **Put back** gets it ready, and the next start swaps it in; what was there goes to `Elucetic Home/before-restore`.

10. **When nobody is signed in to Windows** (`background.go`, `background_windows.go`; Settings, General): a Windows task starts `Elucetic.exe -background` with the PC, as your own account, without administrator rights and without your password being kept. That is a guard: while no control centre runs, it starts one with Watch and Respond. Docker, the clipboard and questions from Windows need a desktop, so the other apps start when somebody opens Elucetic; the one in the background then makes room. After you sign out of Windows it is back within half a minute, and Watch reads what it missed. While this is on, the keys of cloud accounts and messages are locked with a key in your own Windows folder instead of with your sign-in: on a PC whose disk isn't encrypted (BitLocker), somebody who takes the disk out could get at them.

11. **Still you?** (`signin.go`): changing people, passwords, backups or access for other computers asks for your password again when you haven't typed it in the last five minutes, so an unlocked PC or a borrowed browser isn't enough. Wrong passwords are counted per name and per computer: somebody guessing elsewhere slows himself down, not you.

12. **Who can change the program files** (`folder.go`, `folder_windows.go`): on a drive other than C:, Windows lets every account on the PC change files by default, and with them what Elucetic does. Settings, General says so when that is the case and has a button that leaves the folder to you, administrators and Windows.

What no program can stop: an administrator of this PC, or a program that runs as you, can do whatever you can. Keep the PC itself locked and updated, and its disk encrypted.

Tools (`"kind": "tool"`, such as Elucetic Collect) are never started by the control centre on its own.

Build it on any OS with Go and Python (with Pillow):

```
python make_resources.py 3.5.1                 # icon, manifest and version details -> rsrc_windows_amd64.syso
go test ./                                      # discovery, the control centre API, collection kits
ELUCETIC_DEV=300 go test -run TestDevServer ./     # optional: Elucetic Home with pretend apps on :8760, to look at
GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -buildvcs=false -ldflags "-s -w" -o "../Elucetic.exe" .
```
