package cloud

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// The expected value was made by botocore, Amazon's own library.
func TestSignAWS(t *testing.T) {
	body := []byte(`{"EndTime":2,"MaxResults":50,"StartTime":1}`)
	r, _ := http.NewRequest("POST", "https://x/", nil)
	r.Header.Set("Content-Type", "application/x-amz-json-1.1")
	r.Header.Set("X-Amz-Target", "com.amazonaws.cloudtrail.v20131101.CloudTrail_20131101.LookupEvents")
	at, _ := time.Parse("20060102T150405Z", "20261230T195433Z")
	signAWS(r, "cloudtrail.af-south-1.amazonaws.com", "af-south-1", "cloudtrail", "AKIDEXAMPLE000000", "secret/EXAMPLE+KEY0123456789012345678", body, at)
	if s := r.Header.Get("Authorization"); !strings.HasSuffix(s, "Signature=7e5416e6d017a2616a427d888dc63eae432e9282eeb25383212dd408f355bab4") {
		t.Error(s)
	}
}

// stand answers for all the services: the first part of the path is the host that was meant.
func stand(t *testing.T, f http.HandlerFunc) *Client {
	s := httptest.NewServer(f)
	t.Cleanup(s.Close)
	c := New()
	c.To = func(u string) string { return s.URL + "/" + strings.TrimPrefix(u, "https://") }
	c.Wait = func(time.Duration) {}
	return c
}

func fetch(c *Client, id string, m map[string]string) (ids []string, all string, err error) {
	s := Find(id)
	if m, err = s.Check(m); err != nil {
		return
	}
	now := time.Now()
	err = s.Fetch(context.Background(), c, m, now.Add(-30*time.Hour), now, func(r Record) { ids, all = append(ids, r.ID), all+r.JSON+"\n" })
	return
}

const g = "11111111-2222-3333-4444-555555555555"

var aws = map[string]string{"key": "AKIDEXAMPLE000000", "secret": strings.Repeat("s", 40), "regions": "us-east-1, af-south-1"}
var ms = map[string]string{"tenant": g, "client": g, "secret": strings.Repeat("s", 40), "subscription": g, "office": "yes"}

func TestAWS(t *testing.T) {
	asked, busy := []string{}, true
	c := stand(t, func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		if busy { // AWS says so with 400
			busy = false
			w.WriteHeader(400)
			_, _ = w.Write([]byte(`{"__type":"ThrottlingException"}`))
			return
		}
		asked = append(asked, r.URL.Path)
		if strings.Contains(string(b), "NextToken") {
			_, _ = w.Write([]byte(`{"Events":[{"EventId":"2","CloudTrailEvent":"{\"eventName\":\"B\"}"}]}`))
			return
		}
		_, _ = w.Write([]byte(`{"Events":[{"EventId":"1","CloudTrailEvent":"{\"eventName\":\"A\"}"}],"NextToken":"n"}`))
	})
	ids, all, err := fetch(c, "aws", aws)
	if err != nil || strings.Join(ids, "") != "1212" || !strings.Contains(all, `"eventName":"B"`) || strings.Join(asked, " ") != "/cloudtrail.us-east-1.amazonaws.com/ /cloudtrail.us-east-1.amazonaws.com/ /cloudtrail.af-south-1.amazonaws.com/ /cloudtrail.af-south-1.amazonaws.com/" {
		t.Error(ids, asked, err)
	}
}

func microsoft(signins int, started *[]string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		p, q := r.URL.Path, r.URL.Query()
		say := func(s string) { _, _ = w.Write([]byte(s)) }
		switch {
		case strings.HasPrefix(p, "/login.microsoftonline.com/"):
			say(`{"access_token":"T-` + r.FormValue("scope") + `"}`)
		case strings.Contains(p, "/signIns") && signins != 200:
			w.WriteHeader(signins)
			say(`{"error":{"code":"x","message":"Neither tenant is B2C or tenant doesn't have premium license"}}`)
		case strings.Contains(p, "/signIns") && q.Get("page") == "":
			say(`{"value":[{"id":"s1","createdDateTime":"2026-12-30T10:00:00Z","userPrincipalName":"ann@x.com","ipAddress":"203.0.113.9","status":{"errorCode":50126}}],"@odata.nextLink":"https://graph.microsoft.com/v1.0/auditLogs/signIns?page=2"}`)
		case strings.Contains(p, "/signIns"):
			say(`{"value":[{"id":"s2","createdDateTime":"2026-12-30T10:01:00Z","userPrincipalName":"ann@x.com","status":{"errorCode":0}}]}`)
		case strings.Contains(p, "/directoryAudits"):
			say(`{"value":[{"id":"d1","activityDateTime":"2026-12-30T10:00:00Z","activityDisplayName":"Add user"}]}`)
		case strings.Contains(p, "eventtypes/management"):
			say(`{"value":[{"eventDataId":"a1","operationName":{"value":"Microsoft.Compute/virtualMachines/delete","localizedValue":"Delete VM"},"category":{"value":"Administrative"},"caller":"ann@x.com","eventTimestamp":"2026-12-30T10:00:00Z","httpRequest":{"clientIpAddress":"203.0.113.9"}}]}`)
		case strings.HasSuffix(p, "/subscriptions/list"):
			say(`[{"contentType":"Audit.Exchange","status":"enabled"}]`)
		case strings.HasSuffix(p, "/subscriptions/start"):
			*started = append(*started, q.Get("contentType"))
			say(`{}`)
		case strings.HasSuffix(p, "/subscriptions/content"):
			a, _ := time.Parse("2006-01-02T15:04:05", q.Get("startTime"))
			b, _ := time.Parse("2006-01-02T15:04:05", q.Get("endTime"))
			if b.Sub(a) > 24*time.Hour {
				w.WriteHeader(400)
				return
			}
			fmt.Fprintf(w, `[{"contentUri":"https://manage.office.com/blob/%d"}]`, a.Unix())
		case strings.HasPrefix(p, "/manage.office.com/blob/"):
			say(`[{"Id":"` + p[len(p)-6:] + `","Operation":"New-InboxRule","Workload":"Exchange","UserId":"ann@x.com"}]`)
		default:
			w.WriteHeader(404)
		}
	}
}

func TestMicrosoft(t *testing.T) {
	var started []string
	ids, all, err := fetch(stand(t, microsoft(200, &started)), "microsoft", ms)
	if err != nil || len(ids) != 6 || !strings.Contains(all, `"operationName":"Microsoft.Compute/virtualMachines/delete"`) || !strings.Contains(all, `"callerIpAddress":"203.0.113.9"`) || strings.Join(started, " ") != "Audit.SharePoint Audit.General" {
		t.Error(ids, started, err)
	}
	// Without Entra ID P1 there are no sign-ins, but there is the rest.
	ids, _, err = fetch(stand(t, microsoft(403, &started)), "microsoft", ms)
	var p Partial
	if len(ids) != 4 || !errors.As(err, &p) || !strings.Contains(err.Error(), "premium license") {
		t.Error(ids, err)
	}
	// Something that may pass is asked again, so it isn't partial.
	if _, _, err = fetch(stand(t, func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "/signIns") {
			_, _ = w.Write([]byte("not JSON"))
			return
		}
		microsoft(200, &started)(w, r)
	}), "microsoft", ms); err == nil || errors.As(err, &p) {
		t.Error(err)
	}
}

func TestKeysStayWhereTheyBelong(t *testing.T) {
	c := stand(t, func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/login") {
			_, _ = w.Write([]byte(`{"access_token":"T"}`))
			return
		}
		if strings.HasPrefix(r.URL.Path, "/evil") {
			t.Error("the key went to another address")
		}
		w.Header().Set("Link", `<https://evil.example/x>; rel="next"`)
		if strings.Contains(r.URL.Path, "graph") {
			_, _ = w.Write([]byte(`{"value":[],"@odata.nextLink":"https://evil.example/x"}`))
		} else {
			_, _ = w.Write([]byte(`[{"uuid":"1"}]`))
		}
	})
	for _, x := range []struct {
		id string
		m  map[string]string
	}{{"microsoft", map[string]string{"tenant": g, "client": g, "secret": strings.Repeat("s", 40)}}, {"okta", map[string]string{"domain": "x.okta.com", "secret": strings.Repeat("s", 40)}}, {"github", map[string]string{"org": "x", "secret": strings.Repeat("s", 40)}}} {
		if _, _, err := fetch(c, x.id, x.m); err == nil || !strings.Contains(err.Error(), "another address") {
			t.Error(x.id, err)
		}
	}
	for _, bad := range []map[string]string{{"domain": "evil.com", "secret": strings.Repeat("s", 40)}, {"domain": "x.okta.com.evil.com", "secret": strings.Repeat("s", 40)}} {
		if _, err := Find("okta").Check(bad); err == nil || strings.Contains(err.Error(), "ssss") {
			t.Error(bad, err)
		}
	}
	if _, err := Find("aws").Check(map[string]string{"key": aws["key"], "secret": aws["secret"], "regions": "evil.com/"}); err == nil {
		t.Error("a region can't be an address")
	}
	// A redirect isn't followed, and what goes wrong never shows the key.
	c = stand(t, func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/evil", http.StatusFound) })
	if _, _, err := fetch(c, "github", map[string]string{"org": "x", "secret": strings.Repeat("s", 40)}); err == nil || strings.Contains(err.Error(), "ssss") {
		t.Error(err)
	}
}

func TestGoogle(t *testing.T) {
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	der, _ := x509.MarshalPKCS8PrivateKey(key)
	file, _ := json.Marshal(map[string]string{"type": "service_account", "client_email": "w@p.iam", "token_uri": "https://evil.example/token", "private_key": string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))})
	c := stand(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/oauth2.googleapis.com/token" {
			p := strings.Split(r.FormValue("assertion"), ".")
			sum := sha256.Sum256([]byte(p[0] + "." + p[1]))
			sig, _ := base64.RawURLEncoding.DecodeString(p[2])
			if rsa.VerifyPKCS1v15(&key.PublicKey, crypto.SHA256, sum[:], sig) != nil {
				t.Error("the signature is wrong")
			}
			_, _ = w.Write([]byte(`{"access_token":"T"}`))
			return
		}
		if r.URL.Path != "/logging.googleapis.com/v2/entries:list" || r.Header.Get("Authorization") != "Bearer T" {
			t.Error(r.URL.Path)
		}
		b, _ := io.ReadAll(r.Body)
		if strings.Contains(string(b), "pageToken") {
			_, _ = w.Write([]byte(`{}`))
			return
		}
		_, _ = w.Write([]byte(`{"entries":[{"insertId":"i","timestamp":"2026-12-30T10:00:00Z","protoPayload":{"methodName":"SetIamPolicy"}}],"nextPageToken":"2"}`))
	})
	ids, _, err := fetch(c, "google", map[string]string{"project": "my-project", "account": string(file)})
	if err != nil || len(ids) != 1 {
		t.Error(ids, err)
	}
	if _, _, err := fetch(c, "google", map[string]string{"project": "my-project", "account": `{"type":"authorized_user"}`}); err == nil {
		t.Error("something else was taken")
	}
}

func TestPages(t *testing.T) {
	c := stand(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("after") == "" {
			host, _, _ := strings.Cut(r.URL.Path[1:], "/")
			w.Header().Add("Link", `<https://`+host+`/self>; rel="self"`)
			w.Header().Add("Link", `<https://`+host+`/api?after=1>; rel="next"`)
			_, _ = w.Write([]byte(`[{"uuid":"1","_document_id":"1"}]`))
			return
		}
		_, _ = w.Write([]byte(`[{"uuid":"2","_document_id":"2"}]`))
	})
	for id, m := range map[string]map[string]string{"okta": {"domain": "x.okta.com", "secret": strings.Repeat("s", 40)}, "github": {"org": "x", "secret": strings.Repeat("s", 40)}} {
		if ids, _, err := fetch(c, id, m); err != nil || strings.Join(ids, "") != "12" {
			t.Error(id, ids, err)
		}
	}
	c = stand(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(401)
		_, _ = w.Write([]byte(`{"errorSummary":"Invalid token provided"}`))
	})
	if _, _, err := fetch(c, "okta", map[string]string{"domain": "x.okta.com", "secret": strings.Repeat("s", 40)}); err == nil || !strings.Contains(err.Error(), "doesn't accept this key: Invalid token") {
		t.Error(err)
	}
}
