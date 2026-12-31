#!/bin/sh
# Installs the Elucetic agent: a small program that reads this machine's logs and
# sends them, encrypted, to Elucetic Watch. It can't change anything. The
# one thing Watch can have it do is fetch a newer version of itself, signed with
# Elucetic's release key. Remove it with: sudo /opt/elucetic-agent/uninstall.sh
set -eu
with_systemd() {
  groups=''
  for g in systemd-journal adm; do getent group "$g" >/dev/null && groups="$groups $g"; done
  cat > /etc/systemd/system/elucetic-agent.service <<UNIT
[Unit]
Description=Elucetic agent (sends logs to Elucetic Watch)
After=network-online.target
Wants=network-online.target

[Service]
ExecStart=$dir/elucetic-agent run -config /var/lib/elucetic-agent/agent.json
User=elucetic-agent
SupplementaryGroups=$groups
Restart=always
RestartSec=10
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictSUIDSGID=yes
CapabilityBoundingSet=
ReadWritePaths=/var/lib/elucetic-agent
MemoryMax=200M
CPUQuota=25%

[Install]
WantedBy=multi-user.target
UNIT
}
with_openrc() {
  # The agent may only read the system log if its group may: it joins that group.
  g=$(stat -c %G /var/log/messages 2>/dev/null || true)
  case "$g" in
    ''|root|UNKNOWN) [ ! -f /var/log/messages ] || { chgrp elucetic-agent /var/log/messages; chmod g+r /var/log/messages; } ;;
    *) addgroup elucetic-agent "$g" >/dev/null 2>&1 || true ;;
  esac
  cat > /etc/init.d/elucetic-agent <<RC
#!/sbin/openrc-run
name="Elucetic agent"
description="Sends logs to Elucetic Watch"
supervisor=supervise-daemon
command="$dir/elucetic-agent"
command_args="run -config /var/lib/elucetic-agent/agent.json"
command_user="elucetic-agent"
respawn_delay=10
respawn_max=0
depend() { need net; after logger; }
RC
  chmod 755 /etc/init.d/elucetic-agent
}
main() {
  server='{{SERVER}}'; pin='{{PIN}}'; code='{{CODE}}'
  dir=/opt/elucetic-agent
  [ "$(id -u)" = 0 ] || { echo "Elucetic: run this with sudo." >&2; exit 1; }
  init=systemd
  if ! command -v systemctl >/dev/null; then
    command -v rc-service >/dev/null || { echo "Elucetic: this needs a Linux with systemd or OpenRC. Use syslog for this device instead." >&2; exit 1; }
    init=openrc
  fi
  case "$(uname -m)" in
    x86_64) arch=amd64; sum='{{SHA_amd64}}' ;;
    aarch64|arm64) arch=arm64; sum='{{SHA_arm64}}' ;;
    *) echo "Elucetic: there is no agent for $(uname -m) yet. Use syslog for this device instead." >&2; exit 1 ;;
  esac
  umask 022
  tmp=$(mktemp); trap 'rm -f "$tmp"' EXIT
  echo "Elucetic: downloading the agent..."
  curl -fsSk --pinnedpubkey "sha256//$pin" "https://$server/agent/$arch?code=$code" -o "$tmp"
  echo "$sum  $tmp" | sha256sum -c - >/dev/null || { echo "Elucetic: the download is damaged, nothing was installed." >&2; exit 1; }
  if [ $init = systemd ]; then systemctl stop elucetic-agent 2>/dev/null || true; else rc-service elucetic-agent stop >/dev/null 2>&1 || true; fi
  if ! id elucetic-agent >/dev/null 2>&1; then
    if command -v useradd >/dev/null; then useradd --system --no-create-home --shell /usr/sbin/nologin elucetic-agent
    else addgroup -S elucetic-agent; adduser -S -D -H -s /sbin/nologin -G elucetic-agent elucetic-agent; fi
  fi
  mkdir -p "$dir"
  install -m 755 "$tmp" "$dir/elucetic-agent"
  install -d -m 700 -o elucetic-agent -g elucetic-agent /var/lib/elucetic-agent
  rm -f /var/lib/elucetic-agent/state.json
  printf '%s' "$code" | "$dir/elucetic-agent" enrol -server "$server" -pin "$pin" -config /var/lib/elucetic-agent/agent.json
  chown elucetic-agent:elucetic-agent /var/lib/elucetic-agent/agent.json
  if [ $init = systemd ]; then with_systemd; else with_openrc; fi
  cat > "$dir/uninstall.sh" <<'UN'
#!/bin/sh
[ "$(id -u)" = 0 ] || { echo "Run this with sudo." >&2; exit 1; }
/opt/elucetic-agent/elucetic-agent guard-off >/dev/null 2>&1
/opt/elucetic-agent/elucetic-agent who-off >/dev/null 2>&1
if command -v systemctl >/dev/null; then
  systemctl disable --now elucetic-agent elucetic-agent-update.path 2>/dev/null
  rm -f /etc/systemd/system/elucetic-agent.service /etc/systemd/system/elucetic-agent-update.service /etc/systemd/system/elucetic-agent-update.path; systemctl daemon-reload
else
  rc-service elucetic-agent stop; rc-update del elucetic-agent default; rm -f /etc/init.d/elucetic-agent /etc/periodic/15min/elucetic-agent-update
fi
rm -rf /var/lib/elucetic-agent /opt/elucetic-agent
userdel elucetic-agent 2>/dev/null || deluser elucetic-agent 2>/dev/null
echo "The Elucetic agent was removed. Remove the device in Watch too."
UN
  chmod 755 "$dir/uninstall.sh"
  # Updates: the agent only puts them ready. This part, as root, installs what the Elucetic release key signed.
  rm -f "$dir/update.json"
  if [ $init = systemd ]; then
    printf '[Unit]\nDescription=Installs a signed update of the Elucetic agent\n[Service]\nType=oneshot\nExecStart=%s/elucetic-agent apply-update\n' "$dir" > /etc/systemd/system/elucetic-agent-update.service
    printf '[Unit]\nDescription=Waits for an update of the Elucetic agent\n[Path]\nPathChanged=/var/lib/elucetic-agent/update/ready\n[Install]\nWantedBy=multi-user.target\n' > /etc/systemd/system/elucetic-agent-update.path
  elif [ -d /etc/periodic/15min ]; then
    printf '#!/bin/sh\nr=/var/lib/elucetic-agent/update/ready\n[ -f "$r" ] || exit 0\n[ ! -f %s/update.json ] || [ "$r" -nt %s/update.json ] || exit 0\nexec %s/elucetic-agent apply-update\n' "$dir" "$dir" "$dir" > /etc/periodic/15min/elucetic-agent-update
    chmod 755 /etc/periodic/15min/elucetic-agent-update
  fi
  if [ $init = systemd ]; then
    systemctl daemon-reload
    systemctl enable --now elucetic-agent >/dev/null 2>&1
    systemctl enable --now elucetic-agent-update.path >/dev/null 2>&1
  else
    rc-update add elucetic-agent default >/dev/null
    rc-service elucetic-agent start >/dev/null
  fi
  echo "Elucetic: done. This machine now shows in Watch."
}
main
