package files

// RecordKey is where Windows keeps how things were before Elucetic turned recording on.
const RecordKey = `SOFTWARE\Elucetic Watch Recording`

// RecordScript is what PowerShell runs, as administrator, so that Windows writes down
// which programs start (with their command), what PowerShell runs, and which scheduled
// tasks are made. Most detection rules look at those, and Windows writes down none of
// them by itself. Turning it off puts back what was there before.
func RecordScript(on bool) string {
	const (
		programs = "0CCE922B-69AE-11D9-BED3-505054503030" // process creation
		tasks    = "0CCE9227-69AE-11D9-BED3-505054503030" // other object access: scheduled tasks
		begin    = "$ErrorActionPreference = 'Stop'; $k = 'HKLM:\\" + RecordKey + "'; $a = 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System\\Audit'; $s = 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\PowerShell\\ScriptBlockLogging'; try { "
		end      = "exit 0 } catch { exit 3 }"
	)
	set := func(sub, what string) string {
		return "auditpol /set /subcategory:'{" + sub + "}' /success:" + what + " | Out-Null; if ($LASTEXITCODE) { exit 3 }; "
	}
	if on {
		return begin +
			"foreach ($p in $a, $s) { if (-not (Test-Path $p)) { New-Item $p -Force | Out-Null } }; " +
			"if (-not (Test-Path $k)) { $t = Join-Path $env:SystemRoot 'Temp\\elucetic-record.csv'; Remove-Item $t -Force -ErrorAction SilentlyContinue; auditpol /backup /file:$t | Out-Null; $l = Get-Content $t; Remove-Item $t -Force; " +
			"$was = { param($id) [string]($l | Select-String $id | Select-Object -First 1).Line.Split(',')[-1].Trim() }; $wp = & $was '" + programs + "'; $wt = & $was '" + tasks + "'; " +
			"$wa = [string](Get-ItemProperty $a).ProcessCreationIncludeCmdLine_Enabled; $ws = [string](Get-ItemProperty $s).EnableScriptBlockLogging; " +
			"if ($wa -eq '1' -and $ws -eq '1' -and $wt -eq '0') { $wp = '0'; $wa = '0'; $ws = '0' }; " + // Watch before 0.18.1 did this, without keeping what was before
			"$m = (Get-WinEvent -ListLog Security).MaximumSizeInBytes; $o = Get-ItemProperty 'HKLM:\\SOFTWARE\\Elucetic Watch' -ErrorAction SilentlyContinue; if ($o -and $o.SecurityLog) { $m = $o.SecurityLog }; " +
			"New-Item $k -Force | Out-Null; Set-ItemProperty $k Programs $wp; Set-ItemProperty $k Tasks $wt; Set-ItemProperty $k CommandLines $wa; Set-ItemProperty $k Scripts $ws; Set-ItemProperty $k SecurityLog ([string]$m) }; " +
			set(programs, "enable") + set(tasks, "enable") +
			"Set-ItemProperty $a ProcessCreationIncludeCmdLine_Enabled 1 -Type DWord; Set-ItemProperty $s EnableScriptBlockLogging 1 -Type DWord; " +
			"if ((Get-WinEvent -ListLog Security).MaximumSizeInBytes -lt 134217728) { $z = New-Object Diagnostics.Eventing.Reader.EventLogConfiguration 'Security'; $z.MaximumSizeInBytes = 134217728; $z.SaveChanges() }; " + // 20 MB is full within hours
			end
	}
	return begin +
		"$v = Get-ItemProperty $k -ErrorAction SilentlyContinue; $no = '', '0', '2'; " +
		"if ($no -contains [string]$v.Programs) { " + set(programs, "disable") + "}; " +
		"if ($v -and $no -contains [string]$v.Tasks) { " + set(tasks, "disable") + "}; " +
		"if ([string]$v.CommandLines -ne '1' -and (Test-Path $a)) { Set-ItemProperty $a ProcessCreationIncludeCmdLine_Enabled 0 -Type DWord }; " +
		"if ([string]$v.Scripts -ne '1' -and (Test-Path $s)) { Set-ItemProperty $s EnableScriptBlockLogging 0 -Type DWord }; " +
		"if ($v) { if ([long]$v.SecurityLog -gt 1000000 -and -not (Test-Path 'HKLM:\\SOFTWARE\\Elucetic Watch')) { $z = New-Object Diagnostics.Eventing.Reader.EventLogConfiguration 'Security'; $z.MaximumSizeInBytes = [long]$v.SecurityLog; $z.SaveChanges() }; Remove-Item $k -Recurse -Force }; " +
		end
}
