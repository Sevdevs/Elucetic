package win

import "strings"

// Channel is one question to one log of Windows. Windows doesn't take questions with
// more than about twenty conditions, so a log can be here more than once: Key tells
// them apart, and is what the place in the log is kept under.
type Channel struct {
	Key, Name string
	Label     string // empty: only there for the Sigma rules; not every PC has it
	Pick      string
}

// Channels: what to read. The ones with a label hold what a person or Watch's own rules
// can use. The others are for the Sigma rules, and Watch only keeps what a rule finds.
var Channels = append([]Channel{
	{"Security", "Security", "Security log", "(EventID=1102 or EventID=4616 or EventID=4624 or EventID=4625 or EventID=4688 or EventID=4697 or EventID=4698 or EventID=4719 or EventID=4720 or EventID=4724 or EventID=4726 or EventID=4728 or EventID=4732 or EventID=4740 or EventID=4756 or EventID=4771)"},
	{"System", "System", "System log", "(EventID=104 or EventID=7045 or Level=1 or Level=2)"},
	{"Application", "Application", "Application log", "(Level=1 or Level=2)"},
	{"Microsoft-Windows-PowerShell/Operational", "Microsoft-Windows-PowerShell/Operational", "PowerShell log", "(EventID=4104)"},
	{"Microsoft-Windows-Windows Defender/Operational", "Microsoft-Windows-Windows Defender/Operational", "Microsoft Defender log", "(EventID=1006 or EventID=1007 or EventID=1116 or EventID=1117 or EventID=5001 or EventID=5010 or EventID=5012)"},
}, extra()...)

func extra() (out []Channel) {
	const calm = " and Level!=1 and Level!=2" // the rest is read above already
	for _, x := range []struct{ key, ids, and string }{
		{"Security#2", "517 675 4611 4648 4649 4656 4657 4658 4661 4662 4663 4673 4674 4692 4699 4701", ""},
		{"Security#3", "4702 4704 4706 4727 4731 4737 4738 4742 4754 4755 4765 4766 4768 4769 4776 4781", ""},
		{"Security#4", "4794 4799 4825 4898 4899 5136 5137 5140 5145 5156 5157 5379 5441 5447 5449 6423", ""},
		{"System#2", "16 26 35 36 37 38 39 41 42 50 55 56 1001 1031 1032 1033", calm},
		{"System#3", "1034 4100 5723 5805 5829 6038 6039 7023 7034 7036 10001 16990 16991", calm},
		{"Application#2", "1 4 216 325 326 327 524 865 866 867 868 882 1000 1001 1033", calm},
		{"Application#3", "1034 1040 1042 2027 7053 8128 11707 11724 15457 18456 33205", calm},
		{"Microsoft-Windows-PowerShell/Operational#2", "4103", ""},
		{"Microsoft-Windows-Windows Defender/Operational#2", "1009 1015 1119 1121 3002 3007 5007 5013 5101", ""},
		{"Windows PowerShell", "400 600 800", ""},
		{"Microsoft-Windows-Sysmon/Operational", "", ""},
		{"Microsoft-Windows-TaskScheduler/Operational", "106 129 140 141 142", ""},
		{"Microsoft-Windows-Bits-Client/Operational", "3 16403", ""},
		{"Microsoft-Windows-DNS-Client/Operational", "3008", ""},
		{"DNS Server", "150 770 771 6004", ""},
		{"Microsoft-Windows-CodeIntegrity/Operational", "3001 3021 3022 3023 3032 3035 3036 3037 3077 3082 3083 3104", ""},
		{"Microsoft-Windows-Windows Firewall With Advanced Security/Firewall", "2002 2003 2004 2005 2006 2033 2052 2059 2060 2071 2083 2097", ""},
		{"Microsoft-Windows-AppXDeploymentServer/Operational", "400 401 412 441 442 453 454 603 854", ""},
		{"Microsoft-Windows-Security-Mitigations/KernelMode", "11 12", ""},
		{"Microsoft-Windows-TerminalServices-LocalSessionManager/Operational", "21", ""},
		{"Microsoft-Windows-Diagnosis-Scripted/Operational", "101", ""},
		{"Microsoft-Windows-NTLM/Operational", "8001 8002 8004", ""},
		{"Microsoft-Windows-SmbClient/Security", "31017", ""},
		{"Microsoft-Windows-SmbClient/Connectivity", "30803 30804 30806", ""},
		{"Microsoft-Windows-WMI-Activity/Operational", "5858 5859 5861", ""},
		{"OpenSSH/Operational", "4", ""},
		{"Microsoft-Windows-PrintService/Admin", "808", ""},
		{"Microsoft-Windows-PrintService/Operational", "316", ""},
		{"MSExchange Management", "", ""},
		{"Microsoft-Windows-AppLocker/EXE and DLL", "8003 8004 8006 8007 8021 8022 8024 8025", ""},
		{"Microsoft-Windows-CertificateServicesClient-Lifecycle-System/Operational", "1007", ""},
		{"Microsoft-IIS-Configuration/Operational", "29", ""},
		{"Microsoft-Windows-Shell-Core/Operational", "28115", ""},
		{"Microsoft-Windows-LSA/Operational", "300", ""},
	} {
		name, _, _ := strings.Cut(x.key, "#")
		pick := "(EventID>=0)"
		if x.ids != "" {
			pick = "((EventID=" + strings.Join(strings.Fields(x.ids), " or EventID=") + ")" + x.and + ")"
		}
		out = append(out, Channel{x.key, name, "", pick})
	}
	return
}
