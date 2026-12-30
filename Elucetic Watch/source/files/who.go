package files

import "strings"

// WhoScript is what PowerShell runs, as administrator, so that Windows writes down who
// changes something in these folders. It only adds or removes one entry in each folder's
// auditing list; who may open the files stays as it is.
func WhoScript(roots []string, on bool) string {
	q := func(s string) string { return "'" + strings.ReplaceAll(s, "'", "''") + "'" }
	l := make([]string, len(roots))
	for i, r := range roots {
		l[i] = q(r)
	}
	do := "$ErrorActionPreference = 'Stop'; try { "
	if on {
		do += "auditpol /set /subcategory:'{0CCE921D-69AE-11D9-BED3-505054503030}' /success:enable | Out-Null; if ($LASTEXITCODE) { exit 3 }; " +
			"if ((Get-WinEvent -ListLog Security).MaximumSizeInBytes -lt 134217728) { wevtutil sl Security /ms:134217728; if ($LASTEXITCODE) { exit 3 } }; "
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
	return do + "$d.SetAccessControl($a) }; exit 0 } catch { exit 3 }"
}
