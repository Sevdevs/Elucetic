package main

// Lines that arrive already taken apart: programs on Linux, web servers, cloud services.

import (
	"path/filepath"
	"strings"

	"elucetic-watch/logfile"
)

var cloudNames = map[string]string{"aws": "AWS", "azure-signin": "Azure sign-ins", "azure-audit": "Azure audit", "azure-activity": "Azure activity", "azure-risk": "Azure risk", "m365": "Microsoft 365", "gcp": "Google Cloud", "okta": "Okta", "github": "GitHub", "bitbucket": "Bitbucket"}

func anyPart(f map[string]string, names ...string) string {
	for _, n := range names {
		if v := f[n]; v != "" && v != "-" {
			return v
		}
	}
	return ""
}

func parseParts(l AgentLine, e Event) Event {
	raw := map[string]string{}
	for k, v := range l.F {
		if len(raw) < 500 && len(k) < 200 {
			raw[k] = strings.ToValidUTF8(v[:min(len(v), 16000)], "\uFFFD")
		}
	}
	switch {
	case l.Kind == "linux-program":
		e.Src, e.Kind, e.User = "Programs", kProcess, clean(raw["User"], 200)
		e.Msg = clean(raw["CommandLine"], maxMsg)
		e.F["path"], e.F["ParentProcessName"] = clean(raw["Image"], 1500), clean(raw["ParentImage"], 200)
		// What services start all day is only kept when a rule finds something in it.
		e.extra = raw["LogonId"] == "" || raw["LogonId"] == "4294967295"
	case l.Kind == "who": // who changed a file: kept with the change, not by itself
		e.Src, e.User = "who", clean(raw["user"], 200)
		e.F["path"], e.F["with"] = clean(raw["path"], 500), clean(raw["with"], 500)
		e.extra = true
		return e
	case l.Kind == "web":
		e.Src, e.Kind, e.IP, e.User = clean(l.Prog, 60), kWeb, ip(raw["c-ip"]), clean(raw["cs-username"], 200)
		e.F["status"], e.F["page"] = clean(raw["sc-status"], 3), clean(raw["cs-uri-stem"], 500)
		e.extra = true
	case cloudNames[l.Kind] != "":
		e.Src, e.Kind = cloudNames[l.Kind], kCloud
		e.User = clean(anyPart(raw, "userIdentity.userName", "userIdentity.arn", "userPrincipalName", "properties.userPrincipalName", "UserId", "protoPayload.authenticationInfo.principalEmail", "actor.alternateId", "identity", "caller", "initiatedBy.user.userPrincipalName", "properties.initiatedBy.user.userPrincipalName", "actor", "author.name"), 200)
		e.IP = ip(anyPart(raw, "sourceIPAddress", "callerIpAddress", "ipAddress", "ClientIP", "protoPayload.requestMetadata.callerIp", "client.ipAddress", "actor_ip"))
		what := anyPart(raw, "eventName", "Operation", "protoPayload.methodName", "operationName", "activityDisplayName", "eventType", "action", "riskEventType", "auditType.action")
		e.F["event_name"] = clean(what, 200)
		text := what
		if e.User != "" {
			text += " by " + e.User
		}
		if e.IP != "" {
			text += " from " + e.IP
		}
		if x := anyPart(raw, "errorCode", "resultDescription", "ResultStatus", "outcome.result"); x != "" {
			text += " (" + x + ")"
		}
		e.Msg = clean(text+"  "+l.Msg, maxMsg)
		if l.Kind == "azure-signin" || what == "ConsoleLogin" {
			ok := raw["resultType"] == "0" || raw["status.errorCode"] == "0" || strings.Contains(raw["responseElements.ConsoleLogin"], "Success")
			e.F["result"] = map[bool]string{true: "worked", false: "failed"}[ok]
		}
	default:
		return e
	}
	e.raw, e.channel = raw, l.Kind
	return e
}

// fileLines reads the log files a person chose on this PC.
func fileLines(paths []string, old map[string]logfile.Place) (map[string]logfile.Place, []AgentLine, map[string]string) {
	now, ls, notes := logfile.Read(paths, old)
	out := make([]AgentLine, 0, len(ls))
	for _, l := range ls {
		out = append(out, AgentLine{T: l.T, Prog: filepath.Base(strings.ReplaceAll(l.File, `\`, "/")), UID: "file", Msg: l.Text[:min(len(l.Text), 8000)], Kind: l.Kind, F: l.F})
	}
	return now, out, notes
}
