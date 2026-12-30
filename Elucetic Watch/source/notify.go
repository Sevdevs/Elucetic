package main

// Windows notifications. Alerts of the last few seconds share one, so an attack
// gives one message and not twenty.

import (
	"fmt"
	"time"
)

type note struct {
	title string
	sev   int
	id    string
}

// note puts an alert in line for a notification. The hub is locked.
func (h *Hub) noteFor(a *Alert) { h.notes = append(h.notes, note{a.Title, a.Sev, a.ID}) }

// tell shows what is in line.
func (h *Hub) tell() {
	h.mu.Lock()
	n := h.notes
	if len(n) == 0 || time.Since(h.told) < 20*time.Second {
		h.mu.Unlock()
		return
	}
	h.notes, h.told = nil, time.Now()
	show := h.show
	h.mu.Unlock()
	worst := n[0]
	for _, x := range n {
		if x.sev > worst.sev {
			worst = x
		}
	}
	title, link := []string{"", "Low", "Medium", "High", "Critical"}[worst.sev]+" alert", fmt.Sprintf("http://127.0.0.1:%d/#alert=%s", port, worst.id)
	if len(n) > 1 {
		title, link = fmt.Sprintf("%d new alerts", len(n)), fmt.Sprintf("http://127.0.0.1:%d/#alerts", port)
	}
	if show != nil {
		go show(title, worst.title, link)
	}
}

// The words are handed over in the environment, never put into the script, so
// nothing in a log line can become a command.
const toastScript = `$ErrorActionPreference='Stop'
$k='HKCU:\Software\Classes\AppUserModelId\Elucetic.Watch'
if (-not (Test-Path $k)) { New-Item -Path $k -Force | Out-Null }
Set-ItemProperty -Path $k -Name DisplayName -Value 'Elucetic Watch'
[void][Windows.UI.Notifications.ToastNotificationManager,Windows.UI.Notifications,ContentType=WindowsRuntime]
[void][Windows.Data.Xml.Dom.XmlDocument,Windows.Data.Xml.Dom,ContentType=WindowsRuntime]
$x=New-Object Windows.Data.Xml.Dom.XmlDocument
$x.LoadXml('<toast activationType="protocol"><visual><binding template="ToastGeneric"><text/><text/></binding></visual></toast>')
$x.DocumentElement.SetAttribute('launch',$env:ELU_LINK)
$t=$x.GetElementsByTagName('text')
[void]$t.Item(0).AppendChild($x.CreateTextNode($env:ELU_TITLE))
[void]$t.Item(1).AppendChild($x.CreateTextNode($env:ELU_TEXT))
[Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier('Elucetic.Watch').Show([Windows.UI.Notifications.ToastNotification]::new($x))`
