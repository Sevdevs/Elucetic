package main

// More checks. Some belong in every house; the strict ones are what a company or an
// auditor asks for, after the CIS Benchmarks and Microsoft's security baselines, in our
// own words. They have their own place on the page and raise no alert.

import (
	"strconv"
	"strings"
)

func init() {
	checks = append(checks, moreChecks...)
	for _, c := range checks {
		if c.Topic == "" {
			c.Topic = topicOf[c.ID]
		}
	}
}

// topicOf: what the checks in checks.go are about.
var topicOf = map[string]string{"win-firewall-public": "network", "win-firewall-private": "network", "win-uac": "access", "win-defender": "malware", "win-defender-drive": "malware", "win-rdp": "access", "win-smb1": "network",
	"win-smb-guest": "access", "win-autologon": "access", "win-wdigest": "passwords", "win-lsa": "passwords", "win-secureboot": "config", "win-updates": "patch", "win-llmnr": "network", "win-pslog": "logging",
	"lin-ssh-root": "access", "lin-ssh-password": "passwords", "lin-ssh-empty": "passwords", "lin-uid0": "access", "lin-nopass": "passwords", "lin-shadow": "passwords", "lin-passwd": "access", "lin-sudoers": "access",
	"lin-crontab": "access", "lin-aslr": "config", "lin-links": "config", "lin-redirects": "network", "lin-firewall": "network", "lin-updates": "patch", "lin-restart": "patch", "old-services": "crypto"}

// between: good for a whole number from a to b.
func between(key, fallback string, a, b int64) func(*Facts) string {
	return func(f *Facts) string {
		v, ok := f.Values[key]
		if v == "" {
			v = fallback
		}
		n, err := strconv.ParseInt(strings.TrimSuffix(v, "s"), 10, 64)
		if !ok || err != nil {
			return unknown
		}
		if n >= a && n <= b {
			return good
		}
		return bad
	}
}

// without: bad when a list names one of these. Not set means the program's own list, which is fine.
func without(key string, names ...string) func(*Facts) string {
	return func(f *Facts) string {
		v, ok := f.Values[key]
		if !ok {
			return unknown
		}
		if strings.HasPrefix(v, "-") { // what to take away from the usual list
			return good
		}
		for _, n := range names {
			if strings.Contains(v, n) {
				return bad
			}
		}
		return good
	}
}

// option: is this place mounted with this option? It says nothing when it has no mount of its own.
func option(at, name string) func(*Facts) string {
	return func(f *Facts) string {
		v, ok := f.Values["mount:"+at]
		if !ok {
			return none
		}
		if strings.Contains(","+v+",", ","+name+",") {
			return good
		}
		return bad
	}
}

func oldSoftware(f *Facts) string {
	if len(f.Software) == 0 {
		return unknown
	}
	for _, s := range f.Software {
		switch strings.ToLower(s.Name) {
		case "telnetd", "telnet-server", "inetutils-telnetd", "rsh-server", "rsh-redone-server", "ypserv", "nis", "tftpd", "tftp-server", "talkd", "talk-server":
			return bad
		}
	}
	return good
}

var moreChecks = []*Check{
	{ID: "win-firewall-domain", OS: "windows", Name: "Firewall is on for the company's network", Sev: sevHigh, Topic: "network",
		Why: "One infected computer could reach all the others.", Fix: "Open Windows Security, Firewall and network protection, Domain network, and turn it on.", test: firewallOn("Domain")},
	{ID: "win-lmhash", OS: "windows", Name: "Old, easily cracked password hashes aren't kept", Sev: sevHigh, Topic: "passwords",
		Why: "An LM hash is guessed within minutes.", Fix: "Set NoLMHash to 1 under HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa.", test: is("lm-hash", "1", "0")},
	{ID: "win-ntlm", OS: "windows", Name: "The oldest ways to sign in over the network are refused", Sev: sevHigh, Topic: "passwords",
		Why: "Their answers can be cracked by anybody who listens.", Fix: "Set LmCompatibilityLevel to 3 under HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa. 5 is stricter.", test: is("ntlm-level", "3", "0", "1", "2")},
	{ID: "win-ntlm-strict", OS: "windows", Name: "Only the newest NTLM is used, and older ones are refused", Sev: sevLow, Topic: "passwords", Strict: true,
		Why: "It closes the door for old attack tools.", Fix: "Set LmCompatibilityLevel to 5 under HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa. Test old printers and NAS devices first.", test: must("ntlm-level", "3", "5")},
	{ID: "win-anon", OS: "windows", Name: "Strangers can't list the accounts", Sev: sevMedium, Topic: "access",
		Why: "A list of names is half the work for somebody who guesses passwords.", Fix: "Set RestrictAnonymousSAM to 1 under HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa.", test: is("anon-sam", "1", "0")},
	{ID: "win-anon-everyone", OS: "windows", Name: "Strangers don't count as Everyone", Sev: sevMedium, Topic: "access",
		Why: "What is shared with Everyone would be open to people without an account.", Fix: "Set EveryoneIncludesAnonymous to 0 under HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa.", test: is("anon-everyone", "0", "1")},
	{ID: "win-smb-sign", OS: "windows", Name: "File sharing is signed when this PC asks", Sev: sevMedium, Topic: "network", Strict: true,
		Why: "Without it, somebody in between can change files on the way.", Fix: "Set RequireSecuritySignature to 1 under HKLM\\SYSTEM\\CurrentControlSet\\Services\\LanmanWorkstation\\Parameters. Very old NAS devices can't do it.", test: must("smb-sign-client", "?", "1")},
	{ID: "win-smb-sign-server", OS: "windows", Name: "File sharing is signed when this PC answers", Sev: sevMedium, Topic: "network", Strict: true,
		Why: "Without it, a stolen sign-in can be passed on to this PC.", Fix: "Set RequireSecuritySignature to 1 under HKLM\\SYSTEM\\CurrentControlSet\\Services\\LanmanServer\\Parameters.", test: must("smb-sign-server", "0", "1")},
	{ID: "win-idle", OS: "windows", Name: "The screen locks by itself within 15 minutes", Sev: sevMedium, Topic: "access", Strict: true,
		Why: "An open screen in an empty room is open to everybody.", Fix: "Set InactivityTimeoutSecs to 900 under HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System. It counts in seconds.", test: between("idle-lock", "0", 1, 900)},
	{ID: "win-last-user", OS: "windows", Name: "The sign-in screen doesn't show who used the PC last", Sev: sevLow, Topic: "access", Strict: true,
		Why: "A name is half of a sign-in.", Fix: "Set dontdisplaylastusername to 1 under HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System.", test: must("hide-last-user", "0", "1")},
	{ID: "win-remote-rights", OS: "windows", Name: "A local account has no full rights over the network", Sev: sevMedium, Topic: "access",
		Why: "With one stolen password an attacker could go from PC to PC.", Fix: "Set LocalAccountTokenFilterPolicy to 0 under HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System. Some management programs turned it on: ask who needs it.", test: is("remote-full-rights", "0", "1")},
	{ID: "win-uac-desktop", OS: "windows", Name: "The question for full rights can't be answered by a program", Sev: sevMedium, Topic: "access",
		Why: "Without the darkened screen, malware can press Yes itself.", Fix: "Set PromptOnSecureDesktop to 1 under HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System.", test: is("uac-desktop", "1", "0")},
	{ID: "win-autorun", OS: "windows", Name: "Nothing starts by itself from a USB stick", Sev: sevMedium, Topic: "malware", Strict: true,
		Why: "Old malware spread this way for years.", Fix: "Set NoDriveTypeAutoRun to 255 under HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer.", test: must("autorun", "0", "255")},
	{ID: "win-smartscreen", OS: "windows", Name: "Windows warns about unknown downloads (SmartScreen)", Sev: sevMedium, Topic: "malware",
		Why: "It stops many fresh viruses that antivirus doesn't know yet.", Fix: "Remove the policy that turned it off, or set EnableSmartScreen to 1.", test: is("smartscreen", "1", "0")},
	{ID: "win-cloud", OS: "windows", Name: "Defender may ask Microsoft about new files", Sev: sevLow, Topic: "malware",
		Why: "New malware is recognised much sooner that way.", Fix: "Open Windows Security, Virus and threat protection, Manage settings, and turn on Cloud-delivered protection.", test: is("defender-cloud", "?", "0")},
	{ID: "win-tamper", OS: "windows", Name: "Programs can't switch Defender off", Sev: sevHigh, Topic: "malware",
		Why: "The first thing much malware does is turn the antivirus off.", Fix: "Open Windows Security, Virus and threat protection, Manage settings, and turn on Tamper Protection.", test: is("defender-tamper", "?", "0", "4")},
	{ID: "win-pua", OS: "windows", Name: "Defender also stops unwanted programs", Sev: sevLow, Topic: "malware", Strict: true,
		Why: "Adware and fake cleaners often bring worse things along.", Fix: "Open Windows Security, App and browser control, Reputation-based protection settings, and turn on Potentially unwanted app blocking.", test: is("defender-pua", "?", "0")},
	{ID: "win-net-protect", OS: "windows", Name: "Defender blocks known bad addresses for every program", Sev: sevLow, Topic: "malware", Strict: true,
		Why: "It stops malware from calling home, not only in the browser.", Fix: "In PowerShell (Admin): Set-MpPreference -EnableNetworkProtection Enabled", test: must("defender-network", "0", "1")},
	{ID: "win-folders", OS: "windows", Name: "Only trusted programs may change your documents", Sev: sevLow, Topic: "malware", Strict: true,
		Why: "Ransomware can't rewrite what it can't touch.", Fix: "Open Windows Security, Virus and threat protection, Ransomware protection, and turn on Controlled folder access. Some programs need an exception.", test: must("defender-folders", "0", "1")},
	{ID: "win-memory", OS: "windows", Name: "Memory integrity is on", Sev: sevMedium, Topic: "config", Strict: true,
		Why: "It keeps malware out of the heart of Windows.", Fix: "Open Windows Security, Device security, Core isolation details, and turn on Memory integrity. An old driver can be in the way.", test: must("memory-integrity", "0", "1")},
	{ID: "win-ps-policy", OS: "windows", Name: "PowerShell doesn't run any script without asking", Sev: sevMedium, Topic: "config",
		Why: "A script from the internet would start with one double-click.", Fix: "In PowerShell (Admin): Set-ExecutionPolicy RemoteSigned", test: is("ps-policy", "Restricted", "Unrestricted", "Bypass")},
	{ID: "win-audit-commands", OS: "windows", Name: "Windows writes down which programs start", Sev: sevMedium, Topic: "logging",
		Why: "Without it, most detection rules see nothing.", Fix: "In Watch: Rules, Sigma rules, Turn it on.", test: must("audit-commands", "0", "1")},
	{ID: "win-log-size", OS: "windows", Name: "The Security log has room for more than a few hours", Sev: sevMedium, Topic: "logging", Strict: true,
		Why: "A full log drops its oldest lines, which may be the ones you need.", Fix: "In Terminal (Admin): wevtutil sl Security /ms:134217728", test: between("log-size", "20971520", 134217728, 1<<40)},
	{ID: "win-remote-registry", OS: "windows", Name: "Others can't read the settings of this PC", Sev: sevMedium, Topic: "network",
		Why: "The Remote Registry service gives attackers a look inside.", Fix: "Open Services, Remote Registry, and set it to Disabled.", test: is("remote-registry", "4", "2")},
	{ID: "win-print", OS: "windows", Name: "Only administrators can install printer drivers", Sev: sevHigh, Topic: "config",
		Why: "PrintNightmare used this to take over whole companies.", Fix: "Set RestrictDriverInstallationToAdministrators to 1 under HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\Printers\\PointAndPrint.", test: is("print-drivers", "1", "0")},
	{ID: "win-winrm-plain", OS: "windows", Name: "Remote management never goes unencrypted", Sev: sevHigh, Topic: "crypto",
		Why: "Everybody on the way could read and change the commands.", Fix: "Set AllowUnencryptedTraffic to 0 under HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\WinRM\\Service.", test: is("winrm-plain", "0", "1")},
	{ID: "win-winrm-basic", OS: "windows", Name: "Remote management doesn't take plain passwords", Sev: sevMedium, Topic: "passwords",
		Why: "They can be read or guessed.", Fix: "Set AllowBasic to 0 under HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\WinRM\\Service.", test: is("winrm-basic", "0", "1")},
	{ID: "win-rdp-layer", OS: "windows", Name: "Remote Desktop is encrypted the modern way", Sev: sevMedium, Topic: "crypto",
		Why: "The old way can be listened in on.", Fix: "Set SecurityLayer to 2 under HKLM\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server\\WinStations\\RDP-Tcp.", test: onlyIf("rdp", "on", is("rdp-layer", "2", "0"))},
	{ID: "win-elevated", OS: "windows", Name: "Installers don't get full rights by themselves", Sev: sevHigh, Topic: "access",
		Why: "Any user could install anything, with full rights over the PC.", Fix: "Set AlwaysInstallElevated to 0 under HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\Installer.", test: is("install-elevated", "0", "1")},
	{ID: "win-cached", OS: "windows", Name: "Only a few sign-ins are kept for when the network is away", Sev: sevLow, Topic: "passwords", Strict: true,
		Why: "Their hashes can be taken from the disk.", Fix: "Set CachedLogonsCount to 4 under HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon.", test: between("cached-logons", "10", 0, 4)},
	{ID: "win-bitlocker", OS: "windows", Name: "The Windows disk is encrypted (BitLocker)", Sev: sevMedium, Topic: "crypto",
		Why: "Whoever steals the PC can read an unencrypted disk in another one.", Fix: "Open Settings, Privacy and security, Device encryption or BitLocker. Keep the recovery key somewhere else.", test: must("bitlocker", "?", "1")},
	{ID: "win-fw-log", OS: "windows", Name: "The firewall writes down what it stops", Sev: sevLow, Topic: "logging", Strict: true,
		Why: "Without it, nobody sees that somebody is knocking.", Fix: "Set LogDroppedPackets to 1 under HKLM\\SYSTEM\\CurrentControlSet\\Services\\SharedAccess\\Parameters\\FirewallPolicy\\PublicProfile\\Logging.", test: must("fw-log", "0", "1")},
	{ID: "win-scripts", OS: "windows", Name: "Old script files (.vbs, .js) don't start with a double-click", Sev: sevLow, Topic: "malware", Strict: true,
		Why: "Many infected mail attachments are such files.", Fix: "Set Enabled to 0 under HKLM\\SOFTWARE\\Microsoft\\Windows Script Host\\Settings. Some old company scripts need them.", test: must("script-host", "1", "0")},
	{ID: "win-ldap", OS: "windows", Name: "Questions to the company's directory are signed", Sev: sevMedium, Topic: "network",
		Why: "Somebody in between could change the answers.", Fix: "Set LDAPClientIntegrity to 1 under HKLM\\SYSTEM\\CurrentControlSet\\Services\\LDAP.", test: is("ldap-sign", "1", "0")},
	{ID: "win-domain", OS: "windows", Name: "Traffic with the company's servers is signed", Sev: sevMedium, Topic: "network",
		Why: "Somebody in between could pretend to be the server.", Fix: "Set RequireSignOrSeal to 1 under HKLM\\SYSTEM\\CurrentControlSet\\Services\\Netlogon\\Parameters.", test: is("domain-sign", "1", "0")},
	{ID: "win-routing", OS: "windows", Name: "Strangers can't choose the way traffic takes", Sev: sevLow, Topic: "network", Strict: true,
		Why: "It is an old trick to get around firewalls.", Fix: "Set DisableIPSourceRouting to 2 under HKLM\\SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters.", test: must("source-routing", "1", "2")},
	{ID: "win-redirect", OS: "windows", Name: "Strangers can't reroute its traffic", Sev: sevLow, Topic: "network", Strict: true,
		Why: "Somebody on the same network could send the traffic past themselves.", Fix: "Set EnableICMPRedirect to 0 under HKLM\\SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters.", test: must("icmp-redirect", "1", "0")},
	{ID: "win-dll", OS: "windows", Name: "Programs look for their parts in Windows first", Sev: sevMedium, Topic: "config",
		Why: "Otherwise a file in the current folder can take the place of a part of Windows.", Fix: "Set SafeDllSearchMode to 1 under HKLM\\SYSTEM\\CurrentControlSet\\Control\\Session Manager.", test: is("safe-dll", "1", "0")},
	{ID: "win-developer", OS: "windows", Name: "Developer mode is off", Sev: sevLow, Topic: "config", Strict: true,
		Why: "It lets apps in that nobody checked.", Fix: "Open Settings, System, For developers, and turn it off if you don't make apps.", test: is("developer-mode", "0", "1")},
	{ID: "win-pw-length", OS: "windows", Name: "Passwords of this PC have at least 12 characters", Sev: sevMedium, Topic: "passwords", Strict: true,
		Why: "Eight characters are guessed within a day on one graphics card.", Fix: "In Terminal (Admin): net accounts /minpwlen:12. It counts for new passwords.", test: between("pw-length", "?", 12, 999)},
	{ID: "win-lockout", OS: "windows", Name: "An account locks after a few wrong passwords", Sev: sevMedium, Topic: "passwords",
		Why: "Without it, a program can guess day and night.", Fix: "In Terminal (Admin): net accounts /lockoutthreshold:10", test: between("pw-lockout", "?", 1, 10)},
	{ID: "win-guest", OS: "windows", Name: "The guest account is off", Sev: sevHigh, Topic: "access",
		Why: "Anybody could sign in with it.", Fix: "In Terminal (Admin): net user Guest /active:no. Windows may call it something else in your language.", test: is("user-guest", "?", "on")},
	{ID: "win-admin", OS: "windows", Name: "The built-in administrator account is off", Sev: sevLow, Topic: "access", Strict: true,
		Why: "Everybody knows it exists, and it never asks for confirmation.", Fix: "Use an account of your own. Then in Terminal (Admin): net user Administrator /active:no", test: is("user-admin", "?", "on")},
	{ID: "win-no-password", OS: "windows", Name: "No account may have an empty password", Sev: sevMedium, Topic: "passwords",
		Why: "Whoever sits down at the PC is in.", Fix: "Give every account a password, then in Terminal (Admin): net user NAME /passwordreq:yes", test: is("user-no-password", "?", "yes")},
	{ID: "lin-dmesg", OS: "linux", Name: "Only root reads the kernel's messages", Sev: sevLow, Topic: "config", Strict: true,
		Why: "They help an attacker aim.", Fix: "Put kernel.dmesg_restrict = 1 in a file in /etc/sysctl.d, then run sudo sysctl --system.", test: must("sysctl:kernel/dmesg_restrict", "?", "1")},
	{ID: "lin-kptr", OS: "linux", Name: "The kernel hides its addresses", Sev: sevLow, Topic: "config", Strict: true,
		Why: "They help an attacker aim.", Fix: "Put kernel.kptr_restrict = 1 in a file in /etc/sysctl.d, then run sudo sysctl --system.", test: is("sysctl:kernel/kptr_restrict", "?", "0")},
	{ID: "lin-ptrace", OS: "linux", Name: "Programs can't look into each other's memory", Sev: sevMedium, Topic: "config",
		Why: "One infected program could take the passwords out of another.", Fix: "Put kernel.yama.ptrace_scope = 1 in a file in /etc/sysctl.d, then run sudo sysctl --system.", test: is("sysctl:kernel/yama/ptrace_scope", "?", "0")},
	{ID: "lin-bpf", OS: "linux", Name: "Only root loads programs into the kernel", Sev: sevMedium, Topic: "config",
		Why: "Many recent ways to become root start there.", Fix: "Put kernel.unprivileged_bpf_disabled = 1 in a file in /etc/sysctl.d, then run sudo sysctl --system.", test: is("sysctl:kernel/unprivileged_bpf_disabled", "?", "0")},
	{ID: "lin-kexec", OS: "linux", Name: "The kernel can't be swapped while it runs", Sev: sevLow, Topic: "config", Strict: true,
		Why: "It would get around Secure Boot.", Fix: "Put kernel.kexec_load_disabled = 1 in a file in /etc/sysctl.d, then run sudo sysctl --system.", test: must("sysctl:kernel/kexec_load_disabled", "?", "1")},
	{ID: "lin-perf", OS: "linux", Name: "Only root measures the kernel", Sev: sevLow, Topic: "config", Strict: true,
		Why: "The numbers give secrets away.", Fix: "Put kernel.perf_event_paranoid = 2 in a file in /etc/sysctl.d, then run sudo sysctl --system.", test: is("sysctl:kernel/perf_event_paranoid", "?", "-1", "0", "1")},
	{ID: "lin-jit", OS: "linux", Name: "Network filters are hardened", Sev: sevLow, Topic: "config", Strict: true,
		Why: "It makes one kind of attack on the kernel fail.", Fix: "Put net.core.bpf_jit_harden = 2 in a file in /etc/sysctl.d, then run sudo sysctl --system.", test: is("sysctl:net/core/bpf_jit_harden", "?", "0")},
	{ID: "lin-hardlinks", OS: "linux", Name: "Tricks with hard links are blocked", Sev: sevLow, Topic: "config",
		Why: "An attacker could get a program to change the wrong file.", Fix: "Put fs.protected_hardlinks = 1 in a file in /etc/sysctl.d, then run sudo sysctl --system.", test: must("sysctl:fs/protected_hardlinks", "?", "1")},
	{ID: "lin-fifos", OS: "linux", Name: "Tricks with pipes in shared folders are blocked", Sev: sevLow, Topic: "config", Strict: true,
		Why: "An attacker could catch what a program writes.", Fix: "Put fs.protected_fifos = 1 in a file in /etc/sysctl.d, then run sudo sysctl --system.", test: is("sysctl:fs/protected_fifos", "?", "0")},
	{ID: "lin-regular", OS: "linux", Name: "Tricks with files in shared folders are blocked", Sev: sevLow, Topic: "config", Strict: true,
		Why: "An attacker could catch what a program writes.", Fix: "Put fs.protected_regular = 1 in a file in /etc/sysctl.d, then run sudo sysctl --system.", test: is("sysctl:fs/protected_regular", "?", "0")},
	{ID: "lin-dump", OS: "linux", Name: "Programs with root's rights don't leave their memory on disk", Sev: sevMedium, Topic: "config",
		Why: "Passwords would be in it.", Fix: "Put fs.suid_dumpable = 0 in a file in /etc/sysctl.d, then run sudo sysctl --system.", test: is("sysctl:fs/suid_dumpable", "?", "1")},
	{ID: "lin-send-redirect", OS: "linux", Name: "It doesn't reroute the traffic of others", Sev: sevLow, Topic: "network", Strict: true,
		Why: "Only a router has to do that.", Fix: "Put net.ipv4.conf.all.send_redirects = 0 in a file in /etc/sysctl.d, then run sudo sysctl --system.", test: must("sysctl:net/ipv4/conf/all/send_redirects", "?", "0")},
	{ID: "lin-source-route", OS: "linux", Name: "Strangers can't choose the way traffic takes", Sev: sevMedium, Topic: "network",
		Why: "It is an old trick to get around firewalls.", Fix: "Put net.ipv4.conf.all.accept_source_route = 0 in a file in /etc/sysctl.d, then run sudo sysctl --system.", test: must("sysctl:net/ipv4/conf/all/accept_source_route", "?", "0")},
	{ID: "lin-source-route6", OS: "linux", Name: "Nor over IPv6", Sev: sevMedium, Topic: "network",
		Why: "It is an old trick to get around firewalls.", Fix: "Put net.ipv6.conf.all.accept_source_route = 0 in a file in /etc/sysctl.d, then run sudo sysctl --system.", test: is("sysctl:net/ipv6/conf/all/accept_source_route", "?", "1")},
	{ID: "lin-redirects6", OS: "linux", Name: "Strangers can't reroute its IPv6 traffic", Sev: sevLow, Topic: "network", Strict: true,
		Why: "Someone on the same network could send the traffic past themselves.", Fix: "Put net.ipv6.conf.all.accept_redirects = 0 in a file in /etc/sysctl.d, then run sudo sysctl --system.", test: must("sysctl:net/ipv6/conf/all/accept_redirects", "?", "0")},
	{ID: "lin-secure-redirect", OS: "linux", Name: "Not even the router can reroute it", Sev: sevLow, Topic: "network", Strict: true,
		Why: "A router can be faked.", Fix: "Put net.ipv4.conf.all.secure_redirects = 0 in a file in /etc/sysctl.d, then run sudo sysctl --system.", test: must("sysctl:net/ipv4/conf/all/secure_redirects", "?", "0")},
	{ID: "lin-rpfilter", OS: "linux", Name: "Traffic with a false sender is dropped", Sev: sevMedium, Topic: "network", Strict: true,
		Why: "It hides where an attack comes from.", Fix: "Put net.ipv4.conf.all.rp_filter = 1 in a file in /etc/sysctl.d, then run sudo sysctl --system.", test: is("sysctl:net/ipv4/conf/all/rp_filter", "?", "0")},
	{ID: "lin-martians", OS: "linux", Name: "Traffic that can't be real is written down", Sev: sevLow, Topic: "logging", Strict: true,
		Why: "It shows that somebody is trying things.", Fix: "Put net.ipv4.conf.all.log_martians = 1 in a file in /etc/sysctl.d, then run sudo sysctl --system.", test: must("sysctl:net/ipv4/conf/all/log_martians", "?", "1")},
	{ID: "lin-syncookies", OS: "linux", Name: "It survives a flood of half connections", Sev: sevMedium, Topic: "network",
		Why: "One PC could otherwise make it unreachable.", Fix: "Put net.ipv4.tcp_syncookies = 1 in a file in /etc/sysctl.d, then run sudo sysctl --system.", test: is("sysctl:net/ipv4/tcp_syncookies", "?", "0")},
	{ID: "lin-broadcast", OS: "linux", Name: "It doesn't answer pings to everybody", Sev: sevLow, Topic: "network",
		Why: "Attackers use that to flood others.", Fix: "Put net.ipv4.icmp_echo_ignore_broadcasts = 1 in a file in /etc/sysctl.d, then run sudo sysctl --system.", test: is("sysctl:net/ipv4/icmp_echo_ignore_broadcasts", "?", "0")},
	{ID: "lin-ssh-x11", OS: "linux", Name: "SSH doesn't pass windows on", Sev: sevLow, Topic: "config", Strict: true,
		Why: "A broken-into server could look at your screen.", Fix: "Set X11Forwarding no in /etc/ssh/sshd_config, then restart ssh.", test: onlyIf(ssh, "yes", is("ssh:x11forwarding", "no", "yes"))},
	{ID: "lin-ssh-tries", OS: "linux", Name: "SSH hangs up after a few wrong tries", Sev: sevLow, Topic: "passwords", Strict: true,
		Why: "It slows guessing down.", Fix: "Set MaxAuthTries 4 in /etc/ssh/sshd_config, then restart ssh.", test: onlyIf(ssh, "yes", between("ssh:maxauthtries", "6", 1, 4))},
	{ID: "lin-ssh-rhosts", OS: "linux", Name: "SSH doesn't trust old lists of friendly computers", Sev: sevMedium, Topic: "access",
		Why: "Whoever changes such a file gets in without a password.", Fix: "Set IgnoreRhosts yes in /etc/ssh/sshd_config, then restart ssh.", test: onlyIf(ssh, "yes", is("ssh:ignorerhosts", "yes", "no"))},
	{ID: "lin-ssh-hostbased", OS: "linux", Name: "SSH doesn't let a whole computer in", Sev: sevMedium, Topic: "access",
		Why: "One broken-into computer would open this one too.", Fix: "Set HostbasedAuthentication no in /etc/ssh/sshd_config, then restart ssh.", test: onlyIf(ssh, "yes", is("ssh:hostbasedauthentication", "no", "yes"))},
	{ID: "lin-ssh-environment", OS: "linux", Name: "SSH doesn't take settings from the visitor", Sev: sevMedium, Topic: "config",
		Why: "They can be used to get around limits.", Fix: "Set PermitUserEnvironment no in /etc/ssh/sshd_config, then restart ssh.", test: onlyIf(ssh, "yes", is("ssh:permituserenvironment", "no", "yes"))},
	{ID: "lin-ssh-idle", OS: "linux", Name: "SSH hangs up on a dead connection", Sev: sevLow, Topic: "access", Strict: true,
		Why: "A forgotten session stays open for somebody else.", Fix: "Set ClientAliveInterval 300 in /etc/ssh/sshd_config, then restart ssh.", test: onlyIf(ssh, "yes", between("ssh:clientaliveinterval", "0", 1, 900))},
	{ID: "lin-ssh-grace", OS: "linux", Name: "SSH doesn't wait long for a password", Sev: sevLow, Topic: "access", Strict: true,
		Why: "Many half-open sign-ins can fill it up.", Fix: "Set LoginGraceTime 60 in /etc/ssh/sshd_config, then restart ssh.", test: onlyIf(ssh, "yes", between("ssh:logingracetime", "120", 1, 60))},
	{ID: "lin-ssh-ciphers", OS: "linux", Name: "SSH doesn't use old encryption", Sev: sevMedium, Topic: "crypto",
		Why: "It can be broken.", Fix: "Set Ciphers chacha20-poly1305@openssh.com,aes256-gcm@openssh.com,aes128-gcm@openssh.com,aes256-ctr in /etc/ssh/sshd_config, then restart ssh.", test: onlyIf(ssh, "yes", without("ssh:ciphers", "cbc", "arcfour", "3des", "blowfish"))},
	{ID: "lin-ssh-macs", OS: "linux", Name: "SSH doesn't use old checksums", Sev: sevLow, Topic: "crypto",
		Why: "They can be forged.", Fix: "Set MACs hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com in /etc/ssh/sshd_config, then restart ssh.", test: onlyIf(ssh, "yes", without("ssh:macs", "md5", "-96", "ripemd"))},
	{ID: "lin-ssh-kex", OS: "linux", Name: "SSH doesn't agree on keys the old way", Sev: sevMedium, Topic: "crypto",
		Why: "A big attacker can break it.", Fix: "Set KexAlgorithms curve25519-sha256,diffie-hellman-group16-sha512 in /etc/ssh/sshd_config, then restart ssh.", test: onlyIf(ssh, "yes", without("ssh:kexalgorithms", "group1-", "group14-sha1", "group-exchange-sha1"))},
	{ID: "lin-ssh-log", OS: "linux", Name: "SSH writes down who signs in", Sev: sevMedium, Topic: "logging",
		Why: "Otherwise nobody sees that somebody is guessing.", Fix: "Set LogLevel INFO in /etc/ssh/sshd_config, then restart ssh.", test: onlyIf(ssh, "yes", is("ssh:loglevel", "info", "quiet", "fatal", "error"))},
	{ID: "lin-ssh-strict", OS: "linux", Name: "SSH refuses keys that others can change", Sev: sevMedium, Topic: "access",
		Why: "Somebody could add their own key.", Fix: "Set StrictModes yes in /etc/ssh/sshd_config, then restart ssh.", test: onlyIf(ssh, "yes", is("ssh:strictmodes", "yes", "no"))},
	{ID: "lin-gshadow", OS: "linux", Name: "Passwords of groups are private", Sev: sevHigh, Topic: "access",
		Why: "Whoever can read them can guess them at home.", Fix: "Run sudo chmod 640 /etc/gshadow.", test: mode("/etc/gshadow", 0o027)},
	{ID: "lin-group", OS: "linux", Name: "Only root can change the list of groups", Sev: sevHigh, Topic: "access",
		Why: "Any user could put themselves in the group that may use sudo.", Fix: "Run sudo chmod 644 /etc/group.", test: mode("/etc/group", 0o022)},
	{ID: "lin-ssh-file", OS: "linux", Name: "Only root can change the settings of SSH", Sev: sevHigh, Topic: "access",
		Why: "Any user could let themselves in.", Fix: "Run sudo chmod 600 /etc/ssh/sshd_config.", test: mode("/etc/ssh/sshd_config", 0o022)},
	{ID: "lin-sudoers-d", OS: "linux", Name: "Only root can add who may use sudo", Sev: sevHigh, Topic: "access",
		Why: "Any user could give themselves full rights.", Fix: "Run sudo chmod 750 /etc/sudoers.d.", test: mode("/etc/sudoers.d", 0o022)},
	{ID: "lin-cron-d", OS: "linux", Name: "Only root can change /etc/cron.d", Sev: sevHigh, Topic: "access",
		Why: "Any user could have a command run as root.", Fix: "Run sudo chmod 755 /etc/cron.d.", test: mode("/etc/cron.d", 0o022)},
	{ID: "lin-cron-hourly", OS: "linux", Name: "Only root can change /etc/cron.hourly", Sev: sevHigh, Topic: "access",
		Why: "Any user could have a command run as root.", Fix: "Run sudo chmod 755 /etc/cron.hourly.", test: mode("/etc/cron.hourly", 0o022)},
	{ID: "lin-cron-daily", OS: "linux", Name: "Only root can change /etc/cron.daily", Sev: sevHigh, Topic: "access",
		Why: "Any user could have a command run as root.", Fix: "Run sudo chmod 755 /etc/cron.daily.", test: mode("/etc/cron.daily", 0o022)},
	{ID: "lin-cron-weekly", OS: "linux", Name: "Only root can change /etc/cron.weekly", Sev: sevHigh, Topic: "access",
		Why: "Any user could have a command run as root.", Fix: "Run sudo chmod 755 /etc/cron.weekly.", test: mode("/etc/cron.weekly", 0o022)},
	{ID: "lin-cron-monthly", OS: "linux", Name: "Only root can change /etc/cron.monthly", Sev: sevHigh, Topic: "access",
		Why: "Any user could have a command run as root.", Fix: "Run sudo chmod 755 /etc/cron.monthly.", test: mode("/etc/cron.monthly", 0o022)},
	{ID: "lin-root-home", OS: "linux", Name: "Root's own folder is private", Sev: sevLow, Topic: "access", Strict: true,
		Why: "Keys and passwords often lie there.", Fix: "Run sudo chmod 700 /root.", test: mode("/root", 0o077)},
	{ID: "lin-tmp", OS: "linux", Name: "Users can't remove each other's files in /tmp", Sev: sevHigh, Topic: "access",
		Why: "One user could swap the files of another.", Fix: "Run sudo chmod 1777 /tmp.", test: is("tmp-sticky", "?", "no")},
	{ID: "lin-pw-days", OS: "linux", Name: "Passwords have an end date", Sev: sevLow, Topic: "passwords", Strict: true,
		Why: "A stolen password stops working some day. Many experts now prefer a long password without one: accept it here if that is your choice.", Fix: "Set PASS_MAX_DAYS 365 in /etc/login.defs.", test: between("login:pass_max_days", "99999", 1, 365)},
	{ID: "lin-pw-hash", OS: "linux", Name: "Passwords are kept with a modern hash", Sev: sevHigh, Topic: "passwords",
		Why: "Old ones are guessed millions of times faster.", Fix: "Set ENCRYPT_METHOD yescrypt or SHA512 in /etc/login.defs, then have everybody change their password.", test: is("login:encrypt_method", "?", "des", "md5")},
	{ID: "lin-umask", OS: "linux", Name: "New files are private from others", Sev: sevLow, Topic: "access", Strict: true,
		Why: "By default, everybody on the computer can read them.", Fix: "Set UMASK 027 in /etc/login.defs.", test: is("login:umask", "022", "022", "002", "000")},
	{ID: "lin-pw-quality", OS: "linux", Name: "Weak passwords are refused", Sev: sevMedium, Topic: "passwords", Strict: true,
		Why: "People choose the name of their dog.", Fix: "On Ubuntu and Debian: sudo apt install libpam-pwquality", test: is("pam-quality", "?", "no")},
	{ID: "lin-pw-lock", OS: "linux", Name: "Guessing passwords is stopped", Sev: sevMedium, Topic: "passwords", Strict: true,
		Why: "Without it, a program can guess day and night.", Fix: "Install fail2ban, or turn on pam_faillock.", test: is("pam-lock", "?", "no")},
	{ID: "lin-mac", OS: "linux", Name: "Programs are kept in their own box (AppArmor or SELinux)", Sev: sevMedium, Topic: "config",
		Why: "A broken-into web server can't touch the rest.", Fix: "Turn AppArmor or SELinux back on. It is on by default in Ubuntu, Debian and Red Hat.", test: is("mac", "?", "off")},
	{ID: "lin-audit", OS: "linux", Name: "The audit log runs", Sev: sevMedium, Topic: "logging", Strict: true,
		Why: "It writes down which programs start and who changed what.", Fix: "In Watch: Rules, Sigma rules, See which programs start on Linux.", test: is("auditd", "?", "off")},
	{ID: "lin-clock", OS: "linux", Name: "The clock sets itself", Sev: sevMedium, Topic: "logging",
		Why: "With wrong times, nobody can tell what happened first.", Fix: "Run sudo timedatectl set-ntp true.", test: is("clock", "?", "off")},
	{ID: "lin-shm", OS: "linux", Name: "Nothing can be started from shared memory", Sev: sevLow, Topic: "config", Strict: true,
		Why: "Malware likes to hide there: it is never written to disk.", Fix: "Add noexec for /dev/shm in /etc/fstab.", test: option("/dev/shm", "noexec")},
	{ID: "lin-tmp-nosuid", OS: "linux", Name: "Files in /tmp get no special rights", Sev: sevLow, Topic: "config", Strict: true,
		Why: "It stops one way to become root.", Fix: "Give /tmp its own mount with nosuid,nodev in /etc/fstab.", test: option("/tmp", "nosuid")},
	{ID: "lin-old-software", OS: "linux", Name: "No software from the time before encryption", Sev: sevHigh, Topic: "config",
		Why: "Telnet, rsh and the like send passwords readable.", Fix: "Remove the packages telnetd, rsh-server, ypserv or tftpd.", test: oldSoftware},
}
