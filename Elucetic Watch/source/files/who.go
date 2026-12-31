package files

import "strings"

// WhoScript is what PowerShell runs, as administrator, so that Windows writes down who
// changes something in these folders. It only adds or removes one entry in each folder's
// auditing list; who may open the files stays as it is. When it is turned off, the PC
// writes down no more, and keeps no more, than before.
func WhoScript(roots []string, on bool) string {
	q := func(s string) string { return "'" + strings.ReplaceAll(s, "'", "''") + "'" }
	l := make([]string, len(roots))
	for i, r := range roots {
		l[i] = q(r)
	}
	const sub = "0CCE921D-69AE-11D9-BED3-505054503030" // changes of files
	// How the two settings for the whole PC were before the first time is kept in the registry, for the way back.
	do := "$ErrorActionPreference = 'Stop'; $k = 'HKLM:\\SOFTWARE\\Elucetic Watch'; try { "
	if on {
		do += "if (-not (Test-Path $k)) { $was = ''; try { $t = Join-Path $env:SystemRoot 'Temp\\elucetic-audit.csv'; Remove-Item $t -Force -ErrorAction SilentlyContinue; auditpol /backup /file:$t | Out-Null; " +
			"$was = (Get-Content $t | Select-String '" + sub + "' | Select-Object -First 1).Line.Split(',')[-1].Trim(); Remove-Item $t -Force } catch {}; " +
			"New-Item $k -Force | Out-Null; Set-ItemProperty $k FileAudit $was; $m = (Get-WinEvent -ListLog Security).MaximumSizeInBytes; $o = Get-ItemProperty 'HKLM:\\" + RecordKey + "' -ErrorAction SilentlyContinue; if ($o -and $o.SecurityLog) { $m = $o.SecurityLog }; Set-ItemProperty $k SecurityLog $m }; "
		do += "auditpol /set /subcategory:'{" + sub + "}' /success:enable | Out-Null; if ($LASTEXITCODE) { exit 3 }; " +
			"if ((Get-WinEvent -ListLog Security).MaximumSizeInBytes -lt 134217728) { $z = New-Object Diagnostics.Eventing.Reader.EventLogConfiguration 'Security'; $z.MaximumSizeInBytes = 134217728; $z.SaveChanges() }; "
	}
	do += "$r = New-Object Security.AccessControl.FileSystemAuditRule((New-Object Security.Principal.SecurityIdentifier 'S-1-1-0'), 'CreateFiles, AppendData, Delete, DeleteSubdirectoriesAndFiles, ChangePermissions, TakeOwnership', 'ContainerInherit, ObjectInherit', 'None', 'Success'); " +
		"foreach ($p in @(" + strings.Join(l, ", ") + ")) { "
	if !on {
		do += "if (-not (Test-Path -LiteralPath $p)) { continue }; "
	}
	do += "$d = New-Object IO.DirectoryInfo $p; $a = $d.GetAccessControl('Audit'); "
	if on {
		do += "$a.AddAuditRule($r); "
	} else {
		do += "[void]$a.RemoveAuditRule($r); "
	}
	do += "$d.SetAccessControl($a) }; "
	if !on {
		do += "if (Test-Path $k) { $v = Get-ItemProperty $k; if ($v.FileAudit -eq '0' -or $v.FileAudit -eq '2') { auditpol /set /subcategory:'{" + sub + "}' /success:disable | Out-Null }; " +
			"if ([long]$v.SecurityLog -gt 1000000 -and -not (Test-Path 'HKLM:\\" + RecordKey + "')) { $z = New-Object Diagnostics.Eventing.Reader.EventLogConfiguration 'Security'; $z.MaximumSizeInBytes = [long]$v.SecurityLog; $z.SaveChanges() }; Remove-Item $k -Recurse -Force }; "
	}
	return do + "exit 0 } catch { exit 3 }"
}
