package guard

import (
	"bytes"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"time"
)

func run(in string, name string, args ...string) error {
	c := exec.Command(name, args...)
	c.Stdin = strings.NewReader(in)
	var out bytes.Buffer
	c.Stdout, c.Stderr = &out, &out
	if err := c.Run(); err != nil {
		return fmt.Errorf("%s: %v %.300s", name, err, strings.TrimSpace(out.String()))
	}
	return nil
}

func find(name string) string {
	for _, d := range []string{"/usr/sbin/", "/sbin/", "/usr/bin/", "/bin/"} { // not from PATH: this runs as root
		if _, err := os.Stat(d + name); err == nil {
			return d + name
		}
	}
	return ""
}

// NFT is the whole table as nft takes it, replaced in one go. Each address has its own
// end time in the kernel, so blocks end even if the guard is gone.
func NFT(l []Entry, now time.Time) string {
	var v4, v6 []string
	for _, e := range l {
		a, err := netip.ParseAddr(e.IP)
		if err != nil {
			continue
		}
		s := fmt.Sprintf("%s timeout %ds", a, max(1, int(e.Until.Sub(now).Seconds())))
		if a.Is4() {
			v4 = append(v4, s)
		} else {
			v6 = append(v6, s)
		}
	}
	const top = "table inet elucetic {}\ndelete table inet elucetic\n"
	if len(v4)+len(v6) == 0 {
		return top
	}
	set := func(name, kind string, l []string) string {
		el := ""
		if len(l) > 0 {
			el = " elements = { " + strings.Join(l, ", ") + " };"
		}
		return fmt.Sprintf(" set %s { type %s; flags timeout;%s }\n", name, kind, el)
	}
	s := top + "table inet elucetic {\n" + set("bad4", "ipv4_addr", v4) + set("bad6", "ipv6_addr", v6)
	for _, h := range []string{"input", "forward"} { // forward: containers
		s += fmt.Sprintf(" chain %s { type filter hook %s priority -10; policy accept; ip saddr @bad4 drop; ip6 saddr @bad6 drop; }\n", h, h)
	}
	return s + "}\n"
}

func Put(l []Entry, now time.Time) error {
	if p := find("nft"); p != "" {
		return run(NFT(l, now), p, "-f", "-")
	}
	if find("iptables") == "" {
		return errors.New("neither nft nor iptables is installed")
	}
	for _, x := range []struct {
		tool string
		v4   bool
	}{{"iptables", true}, {"ip6tables", false}} {
		p := find(x.tool)
		if p == "" {
			continue
		}
		_ = run("", p, "-N", "ELUCETIC") // there already: fine
		if err := run("", p, "-F", "ELUCETIC"); err != nil {
			return err
		}
		for _, h := range []string{"INPUT", "FORWARD"} {
			if run("", p, "-C", h, "-j", "ELUCETIC") != nil {
				if err := run("", p, "-I", h, "-j", "ELUCETIC"); err != nil {
					return err
				}
			}
		}
		for _, e := range l {
			if a, err := netip.ParseAddr(e.IP); err == nil && a.Is4() == x.v4 {
				if err := run("", p, "-A", "ELUCETIC", "-s", a.String(), "-j", "DROP"); err != nil {
					return err
				}
			}
		}
	}
	return nil
}
