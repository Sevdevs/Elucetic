package cloud

import (
	"bytes"
	"context"
	"crypto"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// ---- Amazon ----------------------------------------------------------------------------

func mac(key []byte, s string) []byte {
	h := hmac.New(sha256.New, key)
	h.Write([]byte(s))
	return h.Sum(nil)
}

// signAWS is AWS Signature Version 4 for a POST to / with a JSON body.
func signAWS(r *http.Request, host, region, service, key, secret string, body []byte, now time.Time) {
	at, day := now.UTC().Format("20060102T150405Z"), now.UTC().Format("20060102")
	r.Header.Set("X-Amz-Date", at)
	sum := sha256.Sum256(body)
	const names = "content-type;host;x-amz-date;x-amz-target"
	canon := "POST\n/\n\ncontent-type:" + r.Header.Get("Content-Type") + "\nhost:" + host + "\nx-amz-date:" + at + "\nx-amz-target:" + r.Header.Get("X-Amz-Target") + "\n\n" + names + "\n" + hex.EncodeToString(sum[:])
	scope := day + "/" + region + "/" + service + "/aws4_request"
	c := sha256.Sum256([]byte(canon))
	k := mac(mac(mac(mac([]byte("AWS4"+secret), day), region), service), "aws4_request")
	r.Header.Set("Authorization", "AWS4-HMAC-SHA256 Credential="+key+"/"+scope+", SignedHeaders="+names+", Signature="+hex.EncodeToString(mac(k, "AWS4-HMAC-SHA256\n"+at+"\n"+scope+"\n"+hex.EncodeToString(c[:]))))
}

func openAWS(c *Client, m map[string]string) (reader, error) {
	return func(ctx context.Context, from, to time.Time, emit func(Record)) error {
		for _, region := range strings.Split(m["regions"], ",") {
			region = strings.TrimSpace(region)
			host, next := "cloudtrail."+region+".amazonaws.com", ""
			for page := 0; ; page++ {
				if page == mostPages {
					return errMany
				}
				in := map[string]any{"StartTime": from.Unix(), "EndTime": to.Unix(), "MaxResults": 50}
				if next != "" {
					in["NextToken"] = next
				}
				body, _ := json.Marshal(in)
				var out struct {
					Events []struct {
						ID    string `json:"EventId"`
						Event string `json:"CloudTrailEvent"`
					}
					NextToken string
				}
				_, err := c.ask(ctx, func() (*http.Request, error) {
					r, err := http.NewRequest(http.MethodPost, c.To("https://"+host+"/"), bytes.NewReader(body))
					if err != nil {
						return nil, err
					}
					r.Header.Set("Content-Type", "application/x-amz-json-1.1")
					r.Header.Set("X-Amz-Target", "com.amazonaws.cloudtrail.v20131101.CloudTrail_20131101.LookupEvents")
					signAWS(r, host, region, "cloudtrail", m["key"], m["secret"], body, c.Now())
					return r, nil
				}, &out)
				if err != nil {
					return fmt.Errorf("%s: %w", region, err)
				}
				for _, e := range out.Events {
					emit(Record{e.ID, e.Event})
				}
				if next = out.NextToken; next == "" {
					break
				}
				c.Wait(600 * time.Millisecond) // two questions a second is all AWS takes
			}
		}
		return nil
	}, nil
}

// ---- Microsoft -------------------------------------------------------------------------

func openMicrosoft(c *Client, m map[string]string) (reader, error) {
	token := func(ctx context.Context, what string) (map[string]string, error) {
		var t struct {
			Token string `json:"access_token"`
		}
		err := c.form(ctx, "https://login.microsoftonline.com/"+m["tenant"]+"/oauth2/v2.0/token", url.Values{"client_id": {m["client"]}, "client_secret": {m["secret"]}, "grant_type": {"client_credentials"}, "scope": {what + "/.default"}}, &t)
		if err == nil && t.Token == "" {
			err = errors.New("Microsoft gave no token")
		}
		return map[string]string{"Authorization": "Bearer " + t.Token}, err
	}
	pages := func(ctx context.Context, h map[string]string, host, u, nextName, idName string, emit func(Record)) error {
		for page := 0; u != ""; page++ {
			if page == mostPages {
				return errMany
			}
			var out map[string]any
			if _, err := c.get(ctx, u, h, &out); err != nil {
				return err
			}
			l, _ := out["value"].([]any)
			for _, x := range l {
				if e, ok := x.(map[string]any); ok {
					emit(record(e, text(e[idName])))
				}
			}
			if u = text(out[nextName]); u != "" {
				if err := stays(u, host); err != nil {
					return err
				}
			}
		}
		return nil
	}
	return func(ctx context.Context, from, to time.Time, emit func(Record)) error {
		const at = "2006-01-02T15:04:05Z"
		a, b := from.Format(at), to.Format(at)
		h, err := token(ctx, "https://graph.microsoft.com")
		if err != nil {
			return err
		}
		done := 0
		var failed []error // one that isn't allowed doesn't hold up the others
		for _, x := range [][3]string{{"directoryAudits", "activityDateTime", "changes"}, {"signIns", "createdDateTime", "sign-ins"}} {
			f := url.Values{"$filter": {x[1] + " ge " + a + " and " + x[1] + " lt " + b}, "$top": {"500"}}
			if err := pages(ctx, h, "graph.microsoft.com", "https://graph.microsoft.com/v1.0/auditLogs/"+x[0]+"?"+f.Encode(), "@odata.nextLink", "id", emit); err != nil {
				failed = append(failed, fmt.Errorf("the %s: %w", x[2], err))
			} else {
				done++
			}
		}
		if s := m["subscription"]; s != "" {
			h, err := token(ctx, "https://management.azure.com")
			if err == nil {
				f := url.Values{"api-version": {"2015-04-01"}, "$filter": {"eventTimestamp ge '" + a + "' and eventTimestamp le '" + b + "'"}}
				err = pages(ctx, h, "management.azure.com", "https://management.azure.com/subscriptions/"+s+"/providers/Microsoft.Insights/eventtypes/management/values?"+f.Encode(), "nextLink", "eventDataId", func(r Record) { emit(plainNames(r)) })
			}
			if err != nil {
				failed = append(failed, fmt.Errorf("Azure's activity log: %w", err))
			} else {
				done++
			}
		}
		if strings.EqualFold(m["office"], "yes") {
			if err := office(ctx, c, m, token, from, to, emit); err != nil {
				failed = append(failed, fmt.Errorf("Microsoft 365: %w", err))
			} else {
				done++
			}
		}
		return partly(done, failed)
	}, nil
}

// plainNames: Azure writes {"value": x, "localizedValue": y} where exports of the same log have just x.
func plainNames(r Record) Record {
	var m map[string]any
	d := json.NewDecoder(strings.NewReader(r.JSON))
	d.UseNumber()
	if d.Decode(&m) != nil {
		return r
	}
	for k, v := range m {
		if x, ok := v.(map[string]any); ok {
			if s, ok := x["value"].(string); ok {
				m[k] = s
			}
		}
	}
	if m["callerIpAddress"] == nil {
		if q, ok := m["httpRequest"].(map[string]any); ok {
			m["callerIpAddress"] = q["clientIpAddress"]
		}
	}
	return record(m, r.ID)
}

func office(ctx context.Context, c *Client, m map[string]string, token func(context.Context, string) (map[string]string, error), from, to time.Time, emit func(Record)) error {
	h, err := token(ctx, "https://manage.office.com")
	if err != nil {
		return err
	}
	const host = "manage.office.com"
	base, by := "https://"+host+"/api/v1.0/"+m["tenant"]+"/activity/feed/subscriptions/", "PublisherIdentifier="+m["tenant"]
	var have []struct{ ContentType, Status string }
	if _, err := c.get(ctx, base+"list?"+by, h, &have); err != nil {
		return err
	}
	on := map[string]bool{}
	for _, x := range have {
		on[x.ContentType] = x.Status == "enabled"
	}
	// Microsoft gives the content of a day at most in one question, and nothing older than seven days.
	if old := c.Now().UTC().Add(-7*24*time.Hour + 10*time.Minute); from.Before(old) {
		from = old
	}
	for _, kind := range []string{"Audit.Exchange", "Audit.SharePoint", "Audit.General"} { // the directory's own comes by way of Graph
		if !on[kind] {
			if _, err := c.ask(ctx, func() (*http.Request, error) {
				r, err := http.NewRequest(http.MethodPost, c.To(base+"start?contentType="+kind+"&"+by), nil)
				if err == nil {
					r.Header.Set("Authorization", h["Authorization"])
				}
				return r, err
			}, nil); err != nil {
				return err
			}
			continue
		}
		for a := from; a.Before(to); a = a.Add(23 * time.Hour) {
			b := a.Add(23 * time.Hour)
			if b.After(to) {
				b = to
			}
			const at = "2006-01-02T15:04:05"
			u := base + "content?contentType=" + kind + "&" + by + "&startTime=" + a.Format(at) + "&endTime=" + b.Format(at)
			for page := 0; u != ""; page++ {
				if page == mostPages {
					return errMany
				}
				var l []struct{ ContentUri string }
				hd, err := c.get(ctx, u, h, &l)
				if err != nil {
					return err
				}
				for _, x := range l {
					if err := stays(x.ContentUri, host); err != nil {
						return err
					}
					var es []map[string]any
					if _, err := c.get(ctx, x.ContentUri, h, &es); err != nil {
						return err
					}
					for _, e := range es {
						emit(record(e, text(e["Id"])))
					}
				}
				if u = hd.Get("NextPageUri"); u != "" {
					if err := stays(u, host); err != nil {
						return err
					}
				}
			}
		}
	}
	return nil
}

// ---- Google ----------------------------------------------------------------------------

func openGoogle(c *Client, m map[string]string) (reader, error) {
	var k struct {
		Type  string `json:"type"`
		Email string `json:"client_email"`
		Key   string `json:"private_key"`
		KeyID string `json:"private_key_id"`
	}
	if json.Unmarshal([]byte(m["account"]), &k) != nil || k.Type != "service_account" || k.Email == "" {
		return nil, errors.New("this isn't the key file of a service account")
	}
	p, _ := pem.Decode([]byte(k.Key))
	if p == nil {
		return nil, errors.New("the private key in the file can't be read")
	}
	parsed, err := x509.ParsePKCS8PrivateKey(p.Bytes)
	key, ok := parsed.(*rsa.PrivateKey)
	if err != nil || !ok {
		return nil, errors.New("the private key in the file can't be read")
	}
	return func(ctx context.Context, from, to time.Time, emit func(Record)) error {
		const tokens = "https://oauth2.googleapis.com/token" // not what the file says: that would be a way to steal a key
		b64 := base64.RawURLEncoding.EncodeToString
		now := c.Now().Unix()
		head, _ := json.Marshal(map[string]string{"alg": "RS256", "typ": "JWT", "kid": k.KeyID})
		claim, _ := json.Marshal(map[string]any{"iss": k.Email, "scope": "https://www.googleapis.com/auth/logging.read", "aud": tokens, "iat": now, "exp": now + 3600})
		jwt := b64(head) + "." + b64(claim)
		sum := sha256.Sum256([]byte(jwt))
		sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, sum[:])
		if err != nil {
			return errors.New("the private key doesn't work")
		}
		var t struct {
			Token string `json:"access_token"`
		}
		if err := c.form(ctx, tokens, url.Values{"grant_type": {"urn:ietf:params:oauth:grant-type:jwt-bearer"}, "assertion": {jwt + "." + b64(sig)}}, &t); err != nil {
			return err
		}
		next := ""
		for page := 0; ; page++ {
			if page == mostPages {
				return errMany
			}
			in := map[string]any{"resourceNames": []string{"projects/" + m["project"]}, "orderBy": "timestamp asc", "pageSize": 1000,
				"filter": `logName:"cloudaudit.googleapis.com" AND receiveTimestamp>="` + from.Format(time.RFC3339) + `" AND receiveTimestamp<"` + to.Format(time.RFC3339) + `"`}
			if next != "" {
				in["pageToken"] = next
			}
			body, _ := json.Marshal(in)
			var out struct {
				Entries       []map[string]any `json:"entries"`
				NextPageToken string           `json:"nextPageToken"`
			}
			if _, err := c.ask(ctx, func() (*http.Request, error) {
				r, err := http.NewRequest(http.MethodPost, c.To("https://logging.googleapis.com/v2/entries:list"), bytes.NewReader(body))
				if err == nil {
					r.Header.Set("Content-Type", "application/json")
					r.Header.Set("Authorization", "Bearer "+t.Token)
				}
				return r, err
			}, &out); err != nil {
				return err
			}
			for _, e := range out.Entries {
				emit(record(e, text(e["insertId"])+text(e["timestamp"])))
			}
			if next = out.NextPageToken; next == "" {
				return nil
			}
		}
	}, nil
}

// ---- Okta and GitHub -------------------------------------------------------------------

func openOkta(c *Client, m map[string]string) (reader, error) {
	return func(ctx context.Context, from, to time.Time, emit func(Record)) error {
		q := url.Values{"since": {from.Format(time.RFC3339)}, "until": {to.Format(time.RFC3339)}, "sortOrder": {"ASCENDING"}, "limit": {"1000"}}
		return follow(ctx, c, "https://"+m["domain"]+"/api/v1/logs?"+q.Encode(), m["domain"], map[string]string{"Authorization": "SSWS " + m["secret"], "Accept": "application/json"}, "uuid", emit)
	}, nil
}

func openGitHub(c *Client, m map[string]string) (reader, error) {
	return func(ctx context.Context, from, to time.Time, emit func(Record)) error {
		q := url.Values{"phrase": {"created:" + from.Format(time.RFC3339) + ".." + to.Format(time.RFC3339)}, "include": {"all"}, "order": {"asc"}, "per_page": {"100"}}
		return follow(ctx, c, "https://api.github.com/orgs/"+m["org"]+"/audit-log?"+q.Encode(), "api.github.com", map[string]string{"Authorization": "Bearer " + m["secret"], "Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28", "User-Agent": "Elucetic-Watch"}, "_document_id", emit)
	}, nil
}

func follow(ctx context.Context, c *Client, u, host string, h map[string]string, id string, emit func(Record)) error {
	for page := 0; u != ""; page++ {
		if page == mostPages {
			return errMany
		}
		var l []map[string]any
		hd, err := c.get(ctx, u, h, &l)
		if err != nil {
			return err
		}
		for _, e := range l {
			emit(record(e, text(e[id])))
		}
		if u = nextLink(hd); len(l) == 0 {
			return nil
		}
		if u != "" {
			if err := stays(u, host); err != nil {
				return err
			}
		}
	}
	return nil
}
