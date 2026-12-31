package main

import (
	"errors"
	"net/http"
	"path/filepath"
	"strings"
	"sync"
)

// Sign-in keeps people out of the pages, but whoever can change Elucetic's files gets past
// it. On a drive other than Windows' own, a new folder is open to every account of the PC.
// Home says so, and closes it when asked: for this Windows account, administrators and Windows.

type folderLock struct {
	mu   sync.Mutex
	open bool // other Windows accounts can change files here
}

func (ag *Agent) lookAtFolder() {
	if ag.ops.FolderOpen == nil {
		return
	}
	is := ag.ops.FolderOpen(ag.root())
	ag.folder.mu.Lock()
	ag.folder.open = is
	ag.folder.mu.Unlock()
}

func (ag *Agent) folderRoutes(api func(path, method string, fn func(w http.ResponseWriter, r *http.Request))) {
	api("/api/folder", http.MethodGet, func(w http.ResponseWriter, r *http.Request) {
		ag.folder.mu.Lock()
		defer ag.folder.mu.Unlock()
		writeJSON(w, 200, map[string]any{"ok": true, "open": ag.folder.open, "folder": ag.root()})
	})
	api("/api/folder/close", http.MethodPost, func(w http.ResponseWriter, r *http.Request) {
		err := errors.New("this only works on Windows")
		if ag.ops.CloseFolder != nil {
			err = ag.ops.CloseFolder(ag.root())
		}
		if err == nil {
			if ag.lookAtFolder(); ag.folder.open {
				err = errors.New("Windows took it, but the folder is still open to other accounts. Is this drive formatted as FAT or exFAT? Those have no locks")
			}
		}
		if err != nil {
			writeJSON(w, 422, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		p, _ := ag.person(r)
		ag.Log("ok", "%s closed Elucetic's folder to other Windows accounts", p.Name)
		writeJSON(w, 200, map[string]any{"ok": true})
	})
}

// openTo are everybody, all who signed in, the group Users, who sits at the PC, and nobody in
// particular. By number, since they have another name in every language.
var openTo = []string{"S-1-1-0", "S-1-5-11", "S-1-5-32-545", "S-1-5-4", "S-1-5-7"}

// folderScript looks at the folder, and at the apps' folders and programs in it: those can
// have rights of their own.
var folderScript = `$w = [Security.AccessControl.FileSystemRights]'WriteData, AppendData, Delete, ChangePermissions, TakeOwnership'; ` +
	`$r = @($env:ELUCETIC_ROOT) + @(Get-ChildItem -LiteralPath $env:ELUCETIC_ROOT -Depth 1 -Force -ErrorAction SilentlyContinue | ForEach-Object FullName) | ` +
	`ForEach-Object { (Get-Acl -LiteralPath $_).GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier]) } | ` +
	`Where-Object { $_.AccessControlType -eq 'Allow' -and ($_.FileSystemRights -band $w) -and $_.IdentityReference.Value -in '` + strings.Join(openTo, "','") + `' }; ` +
	`if ($r) { 'open' } else { 'closed' }`

// closing is what icacls is asked, in this order: nothing from the drive any more and rights
// for three; away with rights somebody gave the others here; and everything inside follows.
func closing(root, me string) [][]string {
	away := []string{root, "/remove:g", "*S-1-3-0"} // and "whoever made it"
	for _, x := range openTo {
		away = append(away, "*"+x)
	}
	return [][]string{
		{root, "/inheritance:r", "/grant:r", "*" + me + ":(OI)(CI)F", "*S-1-5-18:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F"},
		away,
		{filepath.Join(root, "*"), "/reset", "/T", "/C", "/Q"},
	}
}
