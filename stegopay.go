// Package stegopay is the Go client for the StegoPay API: crypto checkout and deposits where you keep the keys.
//
//	client, err := stegopay.New("", "") // STEGOPAY_API_KEY
//	p, err := client.Payments.Create(ctx, stegopay.CreatePaymentParams{AmountUSD: "49.99", OrderID: "o_1"})
//	// send the customer to p.CheckoutURL; mark the order paid from the payment.paid webhook (VerifyWebhook)
//
// Standard library only. Never use it in a browser or app: it needs your secret API key.
package stegopay

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

// Version of this SDK.
const Version = "0.1.2"

// DefaultBaseURL is used when neither New nor STEGOPAY_API_URL gives an API URL.
const DefaultBaseURL = "https://api.stegopay.com"

// Client talks to the StegoPay API. Make one with New and share it.
type Client struct {
	APIKey     string
	BaseURL    string
	HTTPClient *http.Client

	Payments    *PaymentsService
	Addresses   *AddressesService
	Withdrawals *WithdrawalsService
}

// New makes a client. Empty arguments fall back to STEGOPAY_API_KEY and STEGOPAY_API_URL,
// then the URL to DefaultBaseURL.
func New(apiKey, baseURL string) (*Client, error) {
	if apiKey == "" {
		apiKey = os.Getenv("STEGOPAY_API_KEY")
	}
	if baseURL == "" {
		baseURL = os.Getenv("STEGOPAY_API_URL")
	}
	if apiKey == "" {
		return nil, errors.New("stegopay: missing API key (or STEGOPAY_API_KEY)")
	}
	if baseURL == "" {
		baseURL = DefaultBaseURL
	}
	c := &Client{APIKey: apiKey, BaseURL: strings.TrimRight(baseURL, "/"), HTTPClient: &http.Client{Timeout: 15 * time.Second}}
	c.Payments = &PaymentsService{c}
	c.Addresses = &AddressesService{c}
	c.Withdrawals = &WithdrawalsService{c}
	return c, nil
}

// TestMode is true for a stego_test_ key: nothing moves real money.
func (c *Client) TestMode() bool { return strings.HasPrefix(c.APIKey, "stego_test_") }

// Error is a non-2xx answer from the API.
type Error struct {
	Message string
	Status  int
	Body    []byte
}

func (e *Error) Error() string { return fmt.Sprintf("stegopay: %s (HTTP %d)", e.Message, e.Status) }

// Do sends one request and decodes the JSON answer into out (if not nil). Exported for endpoints this SDK
// doesn't wrap yet.
func (c *Client) Do(ctx context.Context, method, path string, query url.Values, body, out any) error {
	u := c.BaseURL + path
	if len(query) > 0 {
		u += "?" + query.Encode()
	}
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, u, rd)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.APIKey)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "stegopay-go/"+Version)
	hc := c.HTTPClient
	if hc == nil {
		hc = http.DefaultClient
	}
	res, err := hc.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	data, err := io.ReadAll(io.LimitReader(res.Body, 8<<20))
	if err != nil {
		return err
	}
	if res.StatusCode < 200 || res.StatusCode > 299 {
		msg := fmt.Sprintf("HTTP %d", res.StatusCode)
		var e struct {
			Detail any    `json:"detail"`
			Error  string `json:"error"`
		}
		if json.Unmarshal(data, &e) == nil {
			if s, ok := e.Detail.(string); ok && s != "" {
				msg = s
			} else if e.Error != "" {
				msg = e.Error
			}
		}
		return &Error{Message: msg, Status: res.StatusCode, Body: data}
	}
	if out == nil || len(data) == 0 {
		return nil
	}
	return json.Unmarshal(data, out)
}

// ------------------------------------------------------------------ payments (hosted checkout)

// CreatePaymentParams for Payments.Create. AmountUSD is a string with at most 2 decimals, e.g. "49.99".
type CreatePaymentParams struct {
	AmountUSD   string         `json:"amount_usd"`
	OrderID     string         `json:"order_id,omitempty"`
	Description string         `json:"description,omitempty"`
	SuccessURL  string         `json:"success_url,omitempty"`
	CancelURL   string         `json:"cancel_url,omitempty"`
	Metadata    map[string]any `json:"metadata,omitempty"`
	// Limit the coins offered, e.g. []string{"USDT-TRON", "USDC-BASE"}.
	Assets []string `json:"assets,omitempty"`
	// Appearance changes how this checkout looks, on top of the design saved in the dashboard: logo (https URL),
	// accent and background ("#rrggbb"), theme, font, radius (0 to 24), layout and panel. nil means the default.
	Appearance map[string]any `json:"appearance,omitempty"`
}

// Payment is a hosted-checkout payment. Amounts are base units of Asset, as strings.
type Payment struct {
	PaymentID      string         `json:"payment_id"`
	OrderID        *string        `json:"order_id"`
	Status         string         `json:"status"`
	AmountUSD      string         `json:"amount_usd"`
	Description    *string        `json:"description"`
	Asset          *string        `json:"asset"`
	Amount         *string        `json:"amount"`
	Address        *string        `json:"address"`
	DestinationTag *string        `json:"destination_tag"`
	Received       string         `json:"received"`
	Metadata       map[string]any `json:"metadata"`
	CheckoutURL    string         `json:"checkout_url"`
	SuccessURL     *string        `json:"success_url"`
	CancelURL      *string        `json:"cancel_url"`
	QuoteExpiresAt *string        `json:"quote_expires_at"`
	ExpiresAt      *string        `json:"expires_at"`
	PaidAt         *string        `json:"paid_at"`
	CreatedAt      *string        `json:"created_at"`
}

// PaymentsService creates and reads payments.
type PaymentsService struct{ c *Client }

// Create a payment and send the customer to CheckoutURL. The same OrderID and amount again returns the same
// payment, so retrying is safe.
func (s *PaymentsService) Create(ctx context.Context, p CreatePaymentParams) (*Payment, error) {
	if p.AmountUSD == "" {
		return nil, errors.New("stegopay: AmountUSD is required")
	}
	var out Payment
	return &out, s.c.Do(ctx, http.MethodPost, "/v1/payments", nil, p, &out)
}

// Get one payment.
func (s *PaymentsService) Get(ctx context.Context, paymentID string) (*Payment, error) {
	var out Payment
	return &out, s.c.Do(ctx, http.MethodGet, "/v1/payments/"+url.PathEscape(paymentID), nil, nil, &out)
}

// ListPaymentsParams for Payments.List. Zero values are left out.
type ListPaymentsParams struct {
	Status   string
	Limit    int
	BeforeID string
}

// List payments, newest first.
func (s *PaymentsService) List(ctx context.Context, p ListPaymentsParams) ([]Payment, error) {
	q := url.Values{}
	if p.Status != "" {
		q.Set("status", p.Status)
	}
	if p.Limit > 0 {
		q.Set("limit", fmt.Sprint(p.Limit))
	}
	if p.BeforeID != "" {
		q.Set("before_id", p.BeforeID)
	}
	var out []Payment
	return out, s.c.Do(ctx, http.MethodGet, "/v1/payments", q, nil, &out)
}

// ------------------------------------------------------------------ deposit addresses

// Address is a customer's permanent deposit address for one asset.
type Address struct {
	CustomerID     string  `json:"customer_id"`
	Asset          string  `json:"asset"`
	Network        string  `json:"network"`
	Address        string  `json:"address"`
	DestinationTag *string `json:"destination_tag"`
}

// AddressesService hands out deposit addresses.
type AddressesService struct{ c *Client }

// Get returns the customer's deposit address for asset (e.g. "USDT-TRON"), making it on first use.
func (s *AddressesService) Get(ctx context.Context, customerID, asset string) (*Address, error) {
	var out Address
	body := map[string]string{"customer_id": customerID, "asset": asset}
	return &out, s.c.Do(ctx, http.MethodPost, "/v1/addresses", nil, body, &out)
}

// ------------------------------------------------------------------ withdrawals

// WithdrawalParams for Withdrawals.Create. Amount is base units of Asset as a decimal string.
type WithdrawalParams struct {
	WithdrawalID   string  // your own id; the same id is never paid twice
	Asset          string  // e.g. "USDT-TRON"
	To             string  // destination address
	Amount         string  // base units, e.g. "25000000" for 25 USDT
	DestinationTag *uint32 // XRP only
	CustomerID     string  // optional, for your records
}

// Withdrawal is a payout to an outside address.
type Withdrawal struct {
	WithdrawalID   string  `json:"withdrawal_id"`
	CustomerID     *string `json:"customer_id"`
	Kind           string  `json:"kind"`
	Asset          string  `json:"asset"`
	Network        string  `json:"network"`
	To             string  `json:"to"`
	DestinationTag *string `json:"destination_tag"`
	Amount         string  `json:"amount"`
	Status         string  `json:"status"`
	Reason         *string `json:"reason"`
	TxID           *string `json:"txid"`
	Fee            *string `json:"fee"`
	CreatedAt      string  `json:"created_at"`
}

// WithdrawalsService sends payouts. Each one is signed with your withdrawal secret, which StegoPay never sees;
// your signer checks that signature against the transaction before signing it.
type WithdrawalsService struct{ c *Client }

// Create a withdrawal. secret is your STEGOPAY_WITHDRAWAL_SECRET (empty = read the environment).
func (s *WithdrawalsService) Create(ctx context.Context, p WithdrawalParams, secret string) (*Withdrawal, error) {
	if secret == "" {
		secret = os.Getenv("STEGOPAY_WITHDRAWAL_SECRET")
	}
	if secret == "" {
		return nil, errors.New("stegopay: missing withdrawal secret (or STEGOPAY_WITHDRAWAL_SECRET)")
	}
	auth, err := WithdrawalAuthorization(secret, p.WithdrawalID, p.Asset, p.To, p.DestinationTag, p.Amount)
	if err != nil {
		return nil, err
	}
	body := map[string]any{"withdrawal_id": p.WithdrawalID, "asset": p.Asset, "to": p.To, "amount": p.Amount,
		"authorization": auth}
	if p.DestinationTag != nil {
		body["destination_tag"] = *p.DestinationTag
	}
	if p.CustomerID != "" {
		body["customer_id"] = p.CustomerID
	}
	var out Withdrawal
	return &out, s.c.Do(ctx, http.MethodPost, "/v1/withdrawals", nil, body, &out)
}

// Get one withdrawal.
func (s *WithdrawalsService) Get(ctx context.Context, withdrawalID string) (*Withdrawal, error) {
	var out Withdrawal
	return &out, s.c.Do(ctx, http.MethodGet, "/v1/withdrawals/"+url.PathEscape(withdrawalID), nil, nil, &out)
}
