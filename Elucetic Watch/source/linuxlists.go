package main

// The lists for Red Hat, Rocky, Alma, SUSE, openSUSE and Alpine. They are fetched when the
// first device with one of them is there.

import (
	"archive/zip"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"elucetic-watch/linuxweak"
)

var (
	osvLists   = "https://osv-vulnerabilities.storage.googleapis.com/"
	alpineList = "https://secdb.alpinelinux.org/"
)

var reTwo = regexp.MustCompile(`^\d+\.\d+`)

// linuxKey names the list a device needs, such as rocky:9.
func linuxKey(f *Facts) string {
	d, r := f.Values["distro"], f.Values["release"]
	switch d {
	case "ubuntu", "debian", "sles", "opensuse-leap":
		return d + ":" + r
	case "opensuse-tumbleweed":
		return d + ":"
	case "rhel", "rocky", "almalinux":
		major, _, _ := strings.Cut(r, ".")
		return d + ":" + major
	case "alpine":
		return d + ":" + reTwo.FindString(r)
	}
	return ""
}

// osvPlace says where the notices for a key are, and which of them are meant. The
// bigger ones aren't fetched every day.
func osvPlace(key string) (file string, which func(eco string) string, every time.Duration) {
	d, r, _ := strings.Cut(key, ":")
	is := func(name string) func(string) string {
		return func(eco string) string {
			if eco == name {
				return key
			}
			return ""
		}
	}
	const day = 20 * time.Hour
	switch d {
	case "rocky":
		return "Rocky Linux", is("Rocky Linux:" + r), day
	case "almalinux":
		return "AlmaLinux", is("AlmaLinux:" + r), day
	case "rhel":
		return "Red Hat", func(eco string) string {
			// The ordinary updates of a release; not those of its paid, longer supported versions.
			e, ok := strings.CutPrefix(eco, "Red Hat:enterprise_linux:"+r)
			if ok && (e == "" || e[0] == ':' || e[0] == '.') {
				return key
			}
			return ""
		}, 3 * day
	case "opensuse-leap":
		return "openSUSE", is("openSUSE:Leap " + r), day
	case "opensuse-tumbleweed":
		return "openSUSE", is("openSUSE:Tumbleweed"), day
	case "sles":
		if m, sp, ok := strings.Cut(r, "."); ok && (m == "12" || m == "15") {
			r = m + " SP" + sp
		}
		return "SUSE", func(eco string) string {
			e, ok := strings.CutPrefix(eco, "SUSE:Linux Enterprise ")
			if ok && (e == "Server "+r || strings.HasPrefix(e, "Module for ") && strings.HasSuffix(e, " "+r)) {
				return key
			}
			return ""
		}, 3 * day
	}
	return "", nil, 0
}

// byName: these notices name the packages as they are installed. The others name what
// the packages were built from.
func byName(key string) bool {
	return strings.HasPrefix(key, "rhel:") || strings.HasPrefix(key, "almalinux:")
}

func (h *Hub) fetchOther(key string) (linuxweak.Linux, error) {
	fresh := linuxweak.Linux{}
	if r, ok := strings.CutPrefix(key, "alpine:"); ok {
		for _, part := range []string{"main", "community"} {
			b, err := fetchList(alpineList + "v" + r + "/" + part + ".json")
			if err != nil {
				return nil, err
			}
			err = fresh.Alpine(io.LimitReader(b, 256<<20), r)
			_ = b.Close()
			if err != nil {
				return nil, err
			}
		}
		return fresh, nil
	}
	file, which, _ := osvPlace(key)
	if file == "" {
		return nil, errors.New("there is no list for it")
	}
	b, err := fetchList(osvLists + strings.ReplaceAll(file, " ", "%20") + "/all.zip")
	if err != nil {
		return nil, err
	}
	defer b.Close()
	f, err := os.CreateTemp(h.dir, ".list-*")
	if err != nil {
		return nil, err
	}
	defer os.Remove(f.Name())
	defer f.Close()
	const most = 4 << 30
	n, err := io.Copy(f, io.LimitReader(b, most+1))
	if err != nil {
		return nil, err
	}
	if n > most {
		return nil, errors.New("the list is too big")
	}
	z, err := zip.NewReader(f, n)
	if err != nil {
		return nil, fmt.Errorf("the list didn't arrive whole: %w", err)
	}
	for i, x := range z.File {
		if filepath.Ext(x.Name) != ".json" {
			continue
		}
		if i%500 == 0 {
			h.weak.say(fmt.Sprintf("Reading %s's notices, %d of %d", file, i+1, len(z.File)), "")
		}
		r, err := x.Open()
		if err != nil {
			return nil, err
		}
		b, err := io.ReadAll(io.LimitReader(r, 256<<20))
		_ = r.Close()
		if err != nil {
			return nil, err
		}
		if err := fresh.OSV(b, which); err != nil {
			return nil, fmt.Errorf("%s: %w", x.Name, err)
		}
	}
	return fresh, nil
}
