package main

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
)

const whoKey = "elucetic"

// whoRules are lines for auditd: the watched folders and the system's own files.
func whoRules(roots []string, programs bool, there func(string) bool) (string, error) {
	var b strings.Builder
	b.WriteString("# Made by: elucetic-agent who-on. Taken away by: elucetic-agent who-off\n")
	seen := map[string]bool{}
	add := func(p string) {
		if !seen[p] && there(p) {
			seen[p] = true
			fmt.Fprintf(&b, "-w %s -p wa -k %s\n", p, whoKey)
		}
	}
	for _, p := range watched {
		if strings.Contains(p, "*") {
			p = filepath.Dir(p)
		}
		add(p)
	}
	for _, r := range roots {
		if strings.ContainsAny(r, " \t\n\"'\\#") {
			return "", fmt.Errorf("%s has a space or quote in its name, which the audit rules can't hold", r)
		}
		if !there(r) {
			return "", fmt.Errorf("%s isn't there", r)
		}
		add(r)
	}
	if programs {
		b.WriteString("-a always,exit -F arch=b64 -S execve -k elucetic-programs\n")
	}
	return b.String(), nil
}

var reLogGroup = regexp.MustCompile(`(?m)^\s*log_group\s*=\s*(\S+)[^\n]*$`)

// who puts the rules where auditd reads them. Where only root may read the audit log, the agent's
// own group gets it too: a setting of auditd, which who-off puts back.
func who(on, programs bool, roots []string) error {
	const rules, conf, before = "/etc/audit/rules.d/elucetic.rules", "/etc/audit/auditd.conf", "/etc/audit/auditd.conf.before-elucetic"
	if _, err := exec.LookPath("auditctl"); err != nil {
		if !on {
			return nil
		}
		return errors.New("this needs the audit service. Install it first: apt install auditd, dnf install audit, or apk add audit")
	}
	if on {
		text, err := whoRules(roots, programs, exists)
		if err != nil {
			return err
		}
		if err := os.MkdirAll(filepath.Dir(rules), 0o750); err != nil {
			return err
		}
		if err := os.WriteFile(rules, []byte(text), 0o640); err != nil {
			return err
		}
		if b, err := os.ReadFile(conf); err == nil {
			m := reLogGroup.FindSubmatch(b)
			if (m == nil || string(m[1]) == "root") && !exists(before) {
				if err := os.WriteFile(before, b, 0o640); err != nil {
					return err
				}
				next := string(b) + "\nlog_group = elucetic-agent\n"
				if m != nil {
					next = reLogGroup.ReplaceAllString(string(b), "log_group = elucetic-agent")
				}
				if err := os.WriteFile(conf, []byte(next), 0o640); err != nil {
					return err
				}
			}
		}
	} else {
		if err := os.Remove(rules); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		if b, err := os.ReadFile(before); err == nil {
			if now, err := os.ReadFile(conf); err == nil { // only this one setting, if somebody changed others since
				old := "log_group = root"
				if m := reLogGroup.Find(b); m != nil {
					old = strings.TrimSpace(string(m))
				}
				if err := os.WriteFile(conf, []byte(reLogGroup.ReplaceAllString(string(now), old)), 0o640); err != nil {
					return err
				}
			}
			_ = os.Remove(before)
		}
	}
	if b, err := os.ReadFile("/run/auditd.pid"); err == nil { // reads its settings again
		if n, err := strconv.Atoi(strings.TrimSpace(string(b))); err == nil && n > 1 {
			_ = syscall.Kill(n, syscall.SIGHUP)
		}
	}
	var out []byte
	var err error
	if p, e := exec.LookPath("augenrules"); e == nil {
		out, err = exec.Command(p, "--load").CombinedOutput()
	} else if on {
		out, err = exec.Command("auditctl", "-R", rules).CombinedOutput()
	}
	if err != nil {
		if strings.Contains(string(out), "immutable") || strings.Contains(string(out), "not permitted") {
			return errors.New("the audit rules are locked on this computer. They count after a restart")
		}
		return fmt.Errorf("the audit service didn't take the rules: %s", strings.TrimSpace(string(out)))
	}
	return nil
}
