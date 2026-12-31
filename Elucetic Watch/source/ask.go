package main

// The search page's side of the server, and saving what people make.

import (
	"errors"
	"fmt"
	"net/http"
	"strconv"

	"elucetic-watch/kql"
)

func (h *Hub) severity(id string) int {
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, a := range h.alerts {
		if a.ID == id {
			return a.Sev
		}
	}
	return 0
}

func (a *App) kqlRoutes(api func(string, string, func(*http.Request, map[string]string) (any, error)), only func(string, func(map[string]string) (any, error)) func(*http.Request, map[string]string) (any, error)) {
	h := a.h
	api(http.MethodGet, "/api/tables", func(_ *http.Request, _ map[string]string) (any, error) {
		out := []map[string]any{}
		for _, t := range h.tables() {
			out = append(out, map[string]any{"name": t.Name, "what": t.What, "cols": t.Cols})
		}
		return map[string]any{"tables": out}, nil
	})
	api(http.MethodPost, "/api/kql", func(r *http.Request, q map[string]string) (any, error) {
		n, _ := strconv.Atoi(q["hours"])
		most := 2000
		if m, err := strconv.Atoi(q["rows"]); err == nil && m > 0 {
			most = min(m, 10000)
		}
		done, err := h.askFor(r.Context(), a.team(r).me().ID)
		if err != nil {
			return nil, err
		}
		defer done()
		res, err := h.query(r.Context(), q["q"], hours(n, 24*3650), most)
		var bad *kql.Error
		if errors.As(err, &bad) {
			return map[string]any{"mistake": map[string]any{"message": bad.Msg, "line": bad.Line, "col": bad.Col}}, nil
		}
		if err != nil {
			return nil, err
		}
		return res, nil
	})
	saved := func(id string, err error) (any, error) {
		if err != nil {
			return nil, err
		}
		return map[string]any{"ok": true, "id": id}, nil
	}
	drop := func(what string) func(*http.Request, map[string]string) (any, error) {
		return func(r *http.Request, q map[string]string) (any, error) {
			if _, err := h.mine(what, q["id"], a.team(r).me()); err != nil {
				return nil, err
			}
			return nil, h.Drop(what, q["id"])
		}
	}
	api(http.MethodPost, "/api/search/save", func(r *http.Request, q map[string]string) (any, error) {
		var s Search
		if err := parse(q["v"], &s); err != nil {
			return nil, err
		}
		var err error
		if s.By, err = h.mine("search", s.ID, a.team(r).me()); err != nil {
			return nil, err
		}
		return saved(h.SaveSearch(s))
	})
	api(http.MethodPost, "/api/board/save", func(r *http.Request, q map[string]string) (any, error) {
		var b Board
		if err := parse(q["v"], &b); err != nil {
			return nil, err
		}
		var err error
		if b.By, err = h.mine("board", b.ID, a.team(r).me()); err != nil {
			return nil, err
		}
		return saved(h.SaveBoard(b))
	})
	api(http.MethodPost, "/api/custom/save", func(r *http.Request, q map[string]string) (any, error) {
		me := a.team(r).me()
		if err := me.check("rules"); err != nil {
			return nil, err
		}
		var c Custom
		if err := parse(q["v"], &c); err != nil {
			return nil, err
		}
		c.By = me.Name
		return saved(h.SaveCustom(c))
	})
	api(http.MethodPost, "/api/auto/save", only("rules", func(q map[string]string) (any, error) {
		var u Auto
		if err := parse(q["v"], &u); err != nil {
			return nil, err
		}
		return saved(h.SaveAuto(u))
	}))
	api(http.MethodPost, "/api/search/drop", drop("search"))
	api(http.MethodPost, "/api/board/drop", drop("board"))
	api(http.MethodPost, "/api/custom/drop", only("rules", func(q map[string]string) (any, error) { return nil, h.Drop("custom", q["id"]) }))
	api(http.MethodPost, "/api/auto/drop", only("rules", func(q map[string]string) (any, error) { return nil, h.Drop("auto", q["id"]) }))
	api(http.MethodPost, "/api/notify/try", only("setup", func(q map[string]string) (any, error) {
		if h.show != nil {
			go h.show("Notifications work", "This is what a serious alert looks like.", fmt.Sprintf("http://127.0.0.1:%d/#settings", port))
		}
		return nil, nil
	}))
}
