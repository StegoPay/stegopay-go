package stegopay

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

type webhookVectors struct {
	Secret string `json:"secret"`
	Cases  []struct {
		Body      string `json:"body"`
		Timestamp int64  `json:"timestamp"`
		Signature string `json:"signature"`
	} `json:"cases"`
}

type withdrawalVectors struct {
	Secret string `json:"secret"`
	Cases  []struct {
		WithdrawalID   string  `json:"withdrawal_id"`
		Asset          string  `json:"asset"`
		To             string  `json:"to"`
		DestinationTag *uint32 `json:"destination_tag"`
		Amount         string  `json:"amount"`
		Canonical      string  `json:"canonical"`
		Authorization  string  `json:"authorization"`
	} `json:"cases"`
	Invalid []struct {
		WithdrawalID   string `json:"withdrawal_id"`
		Asset          string `json:"asset"`
		To             string `json:"to"`
		DestinationTag *int64 `json:"destination_tag"`
		Amount         string `json:"amount"`
		Why            string `json:"why"`
	} `json:"invalid"`
}

func load(t *testing.T, name string, v any) {
	t.Helper()
	b, err := os.ReadFile("fixtures/" + name)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, v); err != nil {
		t.Fatal(err)
	}
}

func headers(ts int64, sig string) http.Header {
	h := http.Header{}
	h.Set("x-stego-timestamp", itoa(ts))
	h.Set("X-Stego-Signature", sig)
	return h
}

func itoa(n int64) string { b, _ := json.Marshal(n); return string(b) }

func TestVerifyWebhookAcceptsEngineSignatures(t *testing.T) {
	var v webhookVectors
	load(t, "webhook-vectors.json", &v)
	for _, c := range v.Cases {
		e, err := VerifyWebhook([]byte(c.Body), headers(c.Timestamp, strings.ToUpper(c.Signature)), v.Secret,
			&VerifyOptions{Now: time.Unix(c.Timestamp+10, 0)})
		if err != nil {
			t.Fatalf("case %s: %v", c.Body, err)
		}
		var want map[string]any
		_ = json.Unmarshal([]byte(c.Body), &want)
		if e.EventID != want["event_id"] || e.Type != want["type"] {
			t.Fatalf("parsed %+v", e)
		}
	}
	e, _ := VerifyWebhook([]byte(v.Cases[0].Body), headers(v.Cases[0].Timestamp, v.Cases[0].Signature), v.Secret,
		&VerifyOptions{Now: time.Unix(v.Cases[0].Timestamp, 0)})
	if !e.IsPaid() {
		t.Fatal("payment.paid should be paid")
	}
	p, err := e.Payment()
	if err != nil || *p.OrderID != "o1" || p.AmountUSD != "49.99" {
		t.Fatalf("payment data %+v %v", p, err)
	}
}

func TestVerifyWebhookRefuses(t *testing.T) {
	var v webhookVectors
	load(t, "webhook-vectors.json", &v)
	c := v.Cases[0]
	now := &VerifyOptions{Now: time.Unix(c.Timestamp, 0)}
	h := headers(c.Timestamp, c.Signature)
	cases := map[string]func() error{
		"tampered": func() error {
			_, err := VerifyWebhook([]byte(strings.Replace(c.Body, "49.99", "4999.00", 1)), h, v.Secret, now)
			return err
		},
		"wrong secret": func() error { _, err := VerifyWebhook([]byte(c.Body), h, "whsec_other", now); return err },
		"stale": func() error {
			_, err := VerifyWebhook([]byte(c.Body), h, v.Secret, &VerifyOptions{Now: time.Unix(c.Timestamp+301, 0)})
			return err
		},
		"future": func() error {
			_, err := VerifyWebhook([]byte(c.Body), h, v.Secret, &VerifyOptions{Now: time.Unix(c.Timestamp-301, 0)})
			return err
		},
		"other timestamp": func() error {
			_, err := VerifyWebhook([]byte(c.Body), headers(c.Timestamp+1, c.Signature), v.Secret, now)
			return err
		},
		"no headers": func() error { _, err := VerifyWebhook([]byte(c.Body), http.Header{}, v.Secret, now); return err },
		"no secret": func() error {
			t.Setenv("STEGOPAY_WEBHOOK_SECRET", "")
			_, err := VerifyWebhook([]byte(c.Body), h, "", now)
			return err
		},
	}
	for name, f := range cases {
		if err := f(); !errors.Is(err, ErrWebhookVerification) {
			t.Errorf("%s: want ErrWebhookVerification, got %v", name, err)
		}
	}
}

func TestWithdrawalAuthorizationMatchesEngine(t *testing.T) {
	var v withdrawalVectors
	load(t, "withdrawal-vectors.json", &v)
	for _, c := range v.Cases {
		got, err := CanonicalWithdrawal(c.WithdrawalID, c.Asset, c.To, c.DestinationTag, c.Amount)
		if err != nil || got != c.Canonical {
			t.Fatalf("canonical %q %v, want %q", got, err, c.Canonical)
		}
		a, _ := WithdrawalAuthorization(v.Secret, c.WithdrawalID, c.Asset, c.To, c.DestinationTag, c.Amount)
		if a != c.Authorization {
			t.Fatalf("authorization %s, want %s", a, c.Authorization)
		}
	}
	for _, c := range v.Invalid {
		if c.DestinationTag != nil && (*c.DestinationTag < 0 || *c.DestinationTag > 0xFFFFFFFF) {
			continue // can't be expressed as *uint32: the type refuses it
		}
		var tag *uint32
		if c.DestinationTag != nil {
			u := uint32(*c.DestinationTag)
			tag = &u
		}
		if _, err := CanonicalWithdrawal(c.WithdrawalID, c.Asset, c.To, tag, c.Amount); err == nil {
			t.Errorf("%s: expected an error", c.Why)
		}
	}
}

type seen struct {
	method, path, auth, ua string
	body                   map[string]any
}

func fakeAPI(t *testing.T, status int, reply string, got *seen) *Client {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		*got = seen{r.Method, r.URL.RequestURI(), r.Header.Get("Authorization"), r.Header.Get("User-Agent"), nil}
		_ = json.Unmarshal(b, &got.body)
		w.WriteHeader(status)
		_, _ = w.Write([]byte(reply))
	}))
	t.Cleanup(srv.Close)
	c, err := New("stego_test_abc", srv.URL+"/")
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestPaymentsCreateGetList(t *testing.T) {
	var got seen
	c := fakeAPI(t, 200, `{"payment_id":"pay_1","status":"open","amount_usd":"49.99","checkout_url":"https://x/c/pay_1","received":"0"}`, &got)
	p, err := c.Payments.Create(context.Background(), CreatePaymentParams{AmountUSD: "49.99", OrderID: "o1"})
	if err != nil || p.CheckoutURL != "https://x/c/pay_1" {
		t.Fatalf("%+v %v", p, err)
	}
	if got.method != "POST" || got.path != "/v1/payments" || got.auth != "Bearer stego_test_abc" || got.ua != "stegopay-go/"+Version {
		t.Fatalf("%+v", got)
	}
	if len(got.body) != 2 || got.body["amount_usd"] != "49.99" || got.body["order_id"] != "o1" {
		t.Fatalf("body %v", got.body)
	}
	look := map[string]any{"accent": "#2340c7", "logo": nil}
	_, _ = c.Payments.Create(context.Background(), CreatePaymentParams{AmountUSD: "1.00", Appearance: look})
	if sent, ok := got.body["appearance"].(map[string]any); !ok || len(sent) != 2 || sent["accent"] != "#2340c7" || sent["logo"] != nil {
		t.Fatalf("body %v", got.body)
	}
	_, _ = c.Payments.Get(context.Background(), "pay/1")
	if got.path != "/v1/payments/pay%2F1" {
		t.Fatalf("path %s", got.path)
	}
	c2 := fakeAPI(t, 200, `[]`, &got)
	if _, err := c2.Payments.List(context.Background(), ListPaymentsParams{Status: "paid", Limit: 5}); err != nil || got.path != "/v1/payments?limit=5&status=paid" {
		t.Fatalf("%s %v", got.path, err)
	}
	if !c.TestMode() {
		t.Fatal("test key")
	}
}

func TestErrorsReadDetailAndError(t *testing.T) {
	var got seen
	for reply, want := range map[string]string{`{"detail":"not found"}`: "not found", `{"error":"unknown asset"}`: "unknown asset", `oops`: "HTTP 400"} {
		c := fakeAPI(t, 400, reply, &got)
		_, err := c.Payments.Get(context.Background(), "x")
		var e *Error
		if !errors.As(err, &e) || e.Message != want || e.Status != 400 {
			t.Fatalf("%s: %v", reply, err)
		}
	}
}

func TestWithdrawalsCreateSignsTheRequest(t *testing.T) {
	var v withdrawalVectors
	load(t, "withdrawal-vectors.json", &v)
	var got seen
	c := fakeAPI(t, 200, `{"withdrawal_id":"w_1002","status":"pending","amount":"1000000"}`, &got)
	tag := uint32(12345)
	w, err := c.Withdrawals.Create(context.Background(), WithdrawalParams{WithdrawalID: "w_1002", Asset: "XRP",
		To: "rPT1Sjq2YGrBMTttX4GZHjKu9dyfzbpAYe", Amount: "1000000", DestinationTag: &tag}, v.Secret)
	if err != nil || w.Status != "pending" {
		t.Fatalf("%+v %v", w, err)
	}
	if got.body["authorization"] != v.Cases[1].Authorization || got.body["destination_tag"] != float64(12345) {
		t.Fatalf("body %v", got.body)
	}
	t.Setenv("STEGOPAY_WITHDRAWAL_SECRET", "")
	if _, err := c.Withdrawals.Create(context.Background(), WithdrawalParams{WithdrawalID: "w", Asset: "ETH", To: "0x1", Amount: "1"}, ""); err == nil {
		t.Fatal("no secret should fail before any request")
	}
	if _, err := c.Withdrawals.Create(context.Background(), WithdrawalParams{WithdrawalID: "w", Asset: "ETH", To: "0x1", Amount: "1.5"}, "s"); err == nil {
		t.Fatal("decimal amount should fail")
	}
}

func sign(secret string, ts int64, body string) string {
	m := hmac.New(sha256.New, []byte(secret))
	m.Write([]byte(itoa(ts) + "." + body))
	return hex.EncodeToString(m.Sum(nil))
}

func TestWebhookHandler(t *testing.T) {
	var v webhookVectors
	load(t, "webhook-vectors.json", &v)
	body := v.Cases[0].Body
	var called []string
	var fail error
	h := WebhookHandler(v.Secret, func(r *http.Request, e *WebhookEvent) error { called = append(called, e.Type); return fail })
	send := func(method, b string, ts int64, sig string) int {
		req := httptest.NewRequest(method, "/hook", strings.NewReader(b))
		req.Header = headers(ts, sig)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec.Code
	}
	now := time.Now().Unix()
	if code := send("POST", body, now, sign(v.Secret, now, body)); code != 200 || len(called) != 1 || called[0] != "payment.paid" {
		t.Fatalf("fresh: %d %v", code, called)
	}
	if code := send("POST", body, v.Cases[0].Timestamp, v.Cases[0].Signature); code != 400 {
		t.Fatalf("stale: %d", code)
	}
	if code := send("POST", strings.Replace(body, "49.99", "4999.00", 1), now, sign(v.Secret, now, body)); code != 400 {
		t.Fatalf("tampered: %d", code)
	}
	if code := send("GET", body, now, sign(v.Secret, now, body)); code != 405 {
		t.Fatalf("GET: %d", code)
	}
	fail = errors.New("db down")
	if code := send("POST", body, now, sign(v.Secret, now, body)); code != 500 {
		t.Fatalf("handler error: %d", code)
	}
	if len(called) != 2 {
		t.Fatalf("calls %v", called)
	}
}

func TestNewDefaultsTheAPIURL(t *testing.T) {
	t.Setenv("STEGOPAY_API_KEY", "")
	t.Setenv("STEGOPAY_API_URL", "")
	if _, err := New("", ""); err == nil {
		t.Fatal("want an error without a key")
	}
	for _, c := range []struct{ arg, env, want string }{
		{"", "", "https://api.stegopay.com"},
		{"", "https://env.example/", "https://env.example"},
		{"https://arg.example", "https://env.example", "https://arg.example"},
	} {
		t.Setenv("STEGOPAY_API_URL", c.env)
		got, err := New("k", c.arg)
		if err != nil || got.BaseURL != c.want {
			t.Fatalf("New(%q) with env %q: %v, %v", c.arg, c.env, got, err)
		}
	}
}
