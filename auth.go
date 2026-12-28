package stegopay

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// ------------------------------------------------------------------ withdrawal authorization

var amountRe = regexp.MustCompile(`^[1-9][0-9]*$`)

func field(name, v string) (string, error) {
	if v == "" || strings.Contains(v, "|") {
		return "", fmt.Errorf("stegopay: bad %s", name)
	}
	for _, r := range v {
		if r < 33 {
			return "", fmt.Errorf("stegopay: bad %s", name)
		}
	}
	return v, nil
}

// CanonicalWithdrawal is the exact string a withdrawal authorization signs:
// v1|withdrawal_id|asset|to|destination_tag|amount.
func CanonicalWithdrawal(withdrawalID, asset, to string, destinationTag *uint32, amount string) (string, error) {
	parts := []string{"v1"}
	for _, f := range [][2]string{{"withdrawal_id", withdrawalID}, {"asset", asset}, {"to", to}} {
		v, err := field(f[0], f[1])
		if err != nil {
			return "", err
		}
		parts = append(parts, v)
	}
	tag := ""
	if destinationTag != nil {
		tag = strconv.FormatUint(uint64(*destinationTag), 10)
	}
	if !amountRe.MatchString(amount) {
		return "", errors.New("stegopay: bad amount (whole base units, no leading zeros, not zero)")
	}
	return strings.Join(append(parts, tag, amount), "|"), nil
}

// WithdrawalAuthorization signs one withdrawal with your withdrawal secret (HMAC-SHA256, lowercase hex).
// Withdrawals.Create does this for you; use it directly if you call the API yourself.
func WithdrawalAuthorization(secret, withdrawalID, asset, to string, destinationTag *uint32, amount string) (string, error) {
	msg, err := CanonicalWithdrawal(withdrawalID, asset, to, destinationTag, amount)
	if err != nil {
		return "", err
	}
	m := hmac.New(sha256.New, []byte(secret))
	m.Write([]byte(msg))
	return hex.EncodeToString(m.Sum(nil)), nil
}

// ------------------------------------------------------------------ webhooks

// ErrWebhookVerification wraps every reason a webhook is refused; test with errors.Is.
var ErrWebhookVerification = errors.New("stegopay: webhook verification failed")

func verr(msg string) error { return fmt.Errorf("%w: %s", ErrWebhookVerification, msg) }

// WebhookEvent is one event. Data is left raw: decode it into PaymentEventData or your own type.
type WebhookEvent struct {
	EventID   string          `json:"event_id"`
	Type      string          `json:"type"`
	CreatedAt string          `json:"created_at"`
	Data      json.RawMessage `json:"data"`
}

// PaymentEventData is the data of payment.* events. Amounts are base units of Asset.
type PaymentEventData struct {
	PaymentID string         `json:"payment_id"`
	OrderID   *string        `json:"order_id"`
	Status    string         `json:"status"`
	AmountUSD string         `json:"amount_usd"`
	Asset     *string        `json:"asset"`
	Amount    *string        `json:"amount"`
	Received  string         `json:"received"`
	Overpaid  string         `json:"overpaid"`
	Metadata  map[string]any `json:"metadata"`
}

// IsPaid is true for payment.paid and payment.paid_late: the order is paid in full.
func (e *WebhookEvent) IsPaid() bool {
	return e.Type == "payment.paid" || e.Type == "payment.paid_late"
}

// Payment decodes Data for payment.* events.
func (e *WebhookEvent) Payment() (*PaymentEventData, error) {
	var d PaymentEventData
	return &d, json.Unmarshal(e.Data, &d)
}

// VerifyOptions tune VerifyWebhook. Zero values mean: 300 s tolerance, the current time.
type VerifyOptions struct {
	Tolerance time.Duration
	Now       time.Time
}

// VerifyWebhook checks a webhook's X-Stego-Signature and X-Stego-Timestamp over the RAW body and returns the
// event. secret is your webhook secret (empty = STEGOPAY_WEBHOOK_SECRET). Events can arrive more than once:
// dedupe by EventID.
func VerifyWebhook(rawBody []byte, header http.Header, secret string, opts *VerifyOptions) (*WebhookEvent, error) {
	if secret == "" {
		secret = os.Getenv("STEGOPAY_WEBHOOK_SECRET")
	}
	if secret == "" {
		return nil, verr("missing webhook secret")
	}
	ts := header.Get("X-Stego-Timestamp")
	sig := strings.ToLower(strings.TrimSpace(header.Get("X-Stego-Signature")))
	n, err := strconv.ParseInt(ts, 10, 64)
	if err != nil || n < 0 || sig == "" || strings.ContainsAny(ts, "+-") {
		return nil, verr("missing X-Stego-Timestamp or X-Stego-Signature")
	}
	tol, now := 300*time.Second, time.Now()
	if opts != nil {
		if opts.Tolerance > 0 {
			tol = opts.Tolerance
		}
		if !opts.Now.IsZero() {
			now = opts.Now
		}
	}
	if math.Abs(float64(now.Unix()-n)) > tol.Seconds() {
		return nil, verr("timestamp too old or in the future")
	}
	m := hmac.New(sha256.New, []byte(secret))
	m.Write([]byte(ts + "."))
	m.Write(rawBody)
	if !hmac.Equal([]byte(hex.EncodeToString(m.Sum(nil))), []byte(sig)) {
		return nil, verr("signature does not match")
	}
	var e WebhookEvent
	if err := json.Unmarshal(rawBody, &e); err != nil {
		return nil, verr("body is not JSON")
	}
	return &e, nil
}

// WebhookHandler returns an http.Handler that verifies each webhook and calls fn. It answers 400 to anything
// not signed by StegoPay, 500 if fn returns an error (StegoPay retries), and 200 otherwise.
func WebhookHandler(secret string, fn func(*http.Request, *WebhookEvent) error) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20))
		if err != nil {
			http.Error(w, "bad body", http.StatusBadRequest)
			return
		}
		e, err := VerifyWebhook(body, r.Header, secret, nil)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if err := fn(r, e); err != nil {
			http.Error(w, "handler failed", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"received":true}`))
	})
}
