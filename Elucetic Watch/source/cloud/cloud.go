// Package cloud fetches the audit logs of cloud services with a key that may only read
// them. It knows a fixed set of addresses, follows no redirects, and never sends a
// key anywhere else.
package cloud

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
)

// Field is something a person fills in.
type Field struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Secret bool   `json:"secret,omitempty"`
	Long   bool   `json:"long,omitempty"`
	Maybe  bool   `json:"maybe,omitempty"` // can be left empty
	Tick   bool   `json:"tick,omitempty"`  // yes or nothing
	Like   string `json:"like,omitempty"`

	is *regexp.Regexp
}

// Service is one kind of account.
type Service struct {
	ID     string   `json:"id"`
	Name   string   `json:"name"`
	Fields []Field  `json:"fields"`
	How    []string `json:"how"`  // what to do there first
	Note   string   `json:"note"` // what it does and doesn't give

	lag  time.Duration // how late something can still appear in a time that was already read
	open func(c *Client, m map[string]string) (reader, error)
}

// Record is one line of an audit log, as the service gives it.
type Record struct {
	ID   string
	JSON string
}

// reader gives everything between two moments, page by page.
type reader func(ctx context.Context, from, to time.Time, emit func(Record)) error

// Client sends the requests. To lets the tests stand in for the services.
type Client struct {
	HTTP *http.Client
	To   func(string) string
	Now  func() time.Time
	Wait func(time.Duration)
}

func New() *Client {
	return &Client{HTTP: &http.Client{Timeout: 2 * time.Minute, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }},
		To: func(s string) string { return s }, Now: time.Now, Wait: time.Sleep}
}

var guid = regexp.MustCompile(`^[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}$`)

var Services = []*Service{
	{ID: "aws", Name: "Amazon Web Services", lag: 30 * time.Minute, open: openAWS,
		Fields: []Field{{ID: "key", Name: "Access key ID", is: regexp.MustCompile(`^[A-Z0-9]{16,128}$`), Like: "AKIA..."}, {ID: "secret", Name: "Secret access key", Secret: true, is: regexp.MustCompile(`^[A-Za-z0-9/+=]{30,128}$`)},
			{ID: "regions", Name: "Regions, with commas between them", Like: "us-east-1, af-south-1", is: regexp.MustCompile(`^[a-z0-9-]+(\s*,\s*[a-z0-9-]+){0,29}$`)}},
		How:  []string{"In IAM, make a user without console access.", "Give it a policy that allows only cloudtrail:LookupEvents, on resource *.", "Make an access key for that user, and paste it here."},
		Note: "Reads who did what in your account (CloudTrail's management events). Sign-ins and IAM are in us-east-1, so keep that one in the list. AWS can be up to 15 minutes late. Files opened in S3 aren't in it."},
	{ID: "microsoft", Name: "Microsoft Entra ID, Azure and Microsoft 365", lag: 40 * time.Minute, open: openMicrosoft,
		Fields: []Field{{ID: "tenant", Name: "Directory (tenant) ID", is: guid}, {ID: "client", Name: "Application (client) ID", is: guid}, {ID: "secret", Name: "Client secret (its value, not its ID)", Secret: true, is: regexp.MustCompile(`^\S{16,200}$`)},
			{ID: "subscription", Name: "Azure subscription ID, for Azure's activity log", Maybe: true, is: guid}, {ID: "office", Name: "Read Microsoft 365 as well", Maybe: true, Tick: true, is: regexp.MustCompile(`^(?i:yes|no)$`)}},
		How: []string{"In Entra ID, App registrations: make a new registration, and a client secret under Certificates & secrets.", "Under API permissions add these application permissions: Microsoft Graph AuditLog.Read.All and Directory.Read.All. For Microsoft 365 also Office 365 Management APIs ActivityFeed.Read. Then choose Grant admin consent.",
			"For Azure's activity log: in the subscription, Access control, give the app the role Reader."},
		Note: "Reads sign-ins and changes in the directory, and if you choose so Azure's activity log and Microsoft 365. Microsoft only gives the sign-ins to directories with Entra ID P1 or P2. Choosing Microsoft 365 also asks Microsoft to start keeping its audit feed for this app; the first of it can take 12 hours."},
	{ID: "google", Name: "Google Cloud", lag: 10 * time.Minute, open: openGoogle,
		Fields: []Field{{ID: "project", Name: "Project ID", is: regexp.MustCompile(`^[a-z][a-z0-9-]{4,28}[a-z0-9]$`)}, {ID: "account", Name: "The key file of the service account (JSON), as text", Secret: true, Long: true}},
		How:    []string{"Make a service account in the project.", "Give it the role Logs Viewer, and nothing else. For the log of who read data also Private Logs Viewer.", "Make a JSON key for it, open the file in Notepad, and paste all of it here. Then delete the file."},
		Note:   "Reads the audit logs of one project."},
	{ID: "okta", Name: "Okta", lag: 5 * time.Minute, open: openOkta,
		Fields: []Field{{ID: "domain", Name: "Your Okta address", Like: "example.okta.com", is: regexp.MustCompile(`^[a-z0-9][a-z0-9-]*\.(okta|oktapreview|okta-emea)\.com$`)}, {ID: "secret", Name: "API token", Secret: true, is: regexp.MustCompile(`^[A-Za-z0-9_-]{20,100}$`)}},
		How:    []string{"Sign in as an administrator who may only read (Read-only Administrator).", "Security, API, Tokens: make a token. It can do what that administrator can."},
		Note:   "Reads the System Log."},
	{ID: "github", Name: "GitHub", lag: 10 * time.Minute, open: openGitHub,
		Fields: []Field{{ID: "org", Name: "Organization", Like: "example", is: regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9-]{0,38}$`)}, {ID: "secret", Name: "Personal access token", Secret: true, is: regexp.MustCompile(`^[A-Za-z0-9_]{30,255}$`)}},
		How:    []string{"As an owner of the organization, make a classic personal access token with only the scope read:audit_log."},
		Note:   "Reads the audit log of an organization. GitHub only gives it to organizations with Enterprise Cloud."},
}

func Find(id string) *Service {
	for _, s := range Services {
		if s.ID == id {
			return s
		}
	}
	return nil
}

// Check looks at what somebody filled in, before it is used.
func (s *Service) Check(m map[string]string) (map[string]string, error) {
	out := map[string]string{}
	for _, f := range s.Fields {
		v := strings.TrimSpace(m[f.ID])
		if v == "" {
			if !f.Maybe {
				return nil, fmt.Errorf("fill in: %s", f.Name)
			}
			continue
		}
		if f.is != nil && !f.is.MatchString(v) || len(v) > 20000 { // never says what was typed: it may be a key
			return nil, fmt.Errorf("this doesn't look right: %s", f.Name)
		}
		out[f.ID] = v
	}
	return out, nil
}

// Lag is how far back to look again, because the service may have been late.
func (s *Service) Lag() time.Duration { return s.lag }

// Fetch gives what happened between two moments.
func (s *Service) Fetch(ctx context.Context, c *Client, m map[string]string, from, to time.Time, emit func(Record)) error {
	r, err := s.open(c, m)
	if err != nil {
		return err
	}
	err = r(ctx, from.UTC(), to.UTC(), emit)
	if errors.Is(err, errMany) {
		err = partly(1, []error{err})
	}
	return err
}

const mostPages = 400

var errMany = errors.New("there was more than Watch reads at once; some of it was skipped")

// ask sends one request and reads the JSON answer. It tries again when the service says it is busy.
func (c *Client) ask(ctx context.Context, make func() (*http.Request, error), out any) (http.Header, error) {
	for try := 0; ; try++ {
		r, err := make()
		if err != nil {
			return nil, errors.New("the request could not be made")
		}
		res, err := c.HTTP.Do(r.WithContext(ctx))
		if err != nil {
			var u *url.Error // its text holds the whole address
			if errors.As(err, &u) {
				err = u.Err
			}
			return nil, fmt.Errorf("%s can't be reached: %w", r.URL.Hostname(), err)
		}
		b, err := io.ReadAll(io.LimitReader(res.Body, 64<<20))
		_ = res.Body.Close()
		if err != nil {
			return nil, fmt.Errorf("the answer of %s broke off", r.URL.Hostname())
		}
		if (res.StatusCode == 429 || res.StatusCode >= 500 || res.StatusCode == 400 && bytes.Contains(b, []byte("ThrottlingException"))) && try < 4 {
			w := time.Duration(1<<try) * 2 * time.Second
			if s, err := time.ParseDuration(res.Header.Get("Retry-After") + "s"); err == nil && s > w {
				w = min(s, time.Minute)
			}
			c.Wait(w)
			continue
		}
		if res.StatusCode < 200 || res.StatusCode > 299 {
			return nil, &refused{r.URL.Hostname(), res.StatusCode, says(b)}
		}
		if out != nil {
			d := json.NewDecoder(bytes.NewReader(b))
			d.UseNumber()
			if err := d.Decode(out); err != nil {
				return nil, fmt.Errorf("the answer of %s can't be read", r.URL.Hostname())
			}
		}
		return res.Header, nil
	}
}

type refused struct {
	host string
	code int
	says string
}

func (e *refused) Error() string {
	t := map[int]string{401: "doesn't accept this key", 403: "says this key may not read it", 404: "says there is no such log"}[e.code]
	if t == "" {
		t = fmt.Sprintf("refused it (%d)", e.code)
	}
	if e.says != "" {
		t += ": " + e.says
	}
	return e.host + " " + t
}

// Partial means that the rest did arrive, and that asking again for the same won't help.
type Partial struct{ error }

func partly(done int, failed []error) error {
	if len(failed) == 0 {
		return nil
	}
	for _, e := range failed {
		var r *refused
		if done == 0 || !errors.As(e, &r) && !errors.Is(e, errMany) {
			return errors.Join(failed...)
		}
	}
	return Partial{errors.Join(failed...)}
}

// says finds the reason in an answer that is an error; every service puts it somewhere else.
func says(b []byte) string {
	var m map[string]any
	if json.Unmarshal(b, &m) != nil {
		return ""
	}
	pick := func(m map[string]any) string {
		for _, k := range []string{"error_description", "message", "Message", "errorSummary", "__type"} {
			if s, ok := m[k].(string); ok && s != "" {
				s, _, _ = strings.Cut(s, "\n")
				s, _, _ = strings.Cut(s, " Trace ID")
				return s[:min(len(s), 300)]
			}
		}
		return ""
	}
	if s := pick(m); s != "" {
		return s
	}
	if e, ok := m["error"].(map[string]any); ok {
		return pick(e)
	}
	return ""
}

func (c *Client) get(ctx context.Context, u string, h map[string]string, out any) (http.Header, error) {
	return c.ask(ctx, func() (*http.Request, error) {
		r, err := http.NewRequest(http.MethodGet, c.To(u), nil)
		if err == nil {
			for k, v := range h {
				r.Header.Set(k, v)
			}
		}
		return r, err
	}, out)
}

func (c *Client) form(ctx context.Context, u string, v url.Values, out any) error {
	_, err := c.ask(ctx, func() (*http.Request, error) {
		r, err := http.NewRequest(http.MethodPost, c.To(u), strings.NewReader(v.Encode()))
		if err == nil {
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
		return r, err
	}, out)
	return err
}

// stays makes sure that the next page is at the same place: an answer can't send the key elsewhere.
func stays(next, host string) error {
	u, err := url.Parse(next)
	if err != nil || u.Scheme != "https" || u.Host != host || u.User != nil {
		return fmt.Errorf("%s pointed to another address", host)
	}
	return nil
}

func text(v any) string {
	switch x := v.(type) {
	case string:
		return x
	case json.Number:
		return x.String()
	}
	return ""
}

func record(m map[string]any, id string) Record {
	b, _ := json.Marshal(m)
	return Record{id, string(b)}
}

var reNext = regexp.MustCompile(`<([^>]+)>;\s*rel="next"`)

func nextLink(h http.Header) string {
	if m := reNext.FindStringSubmatch(strings.Join(h.Values("Link"), ", ")); m != nil {
		return m[1]
	}
	return ""
}
