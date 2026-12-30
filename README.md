# stegopay (Go)

Go client for [StegoPay](https://stegopay.com): crypto checkout, deposit addresses and withdrawals where you keep
the keys. Standard library only.

```sh
go get github.com/StegoPay/stegopay-go
```

Environment: `STEGOPAY_API_KEY`, `STEGOPAY_WEBHOOK_SECRET`, and `STEGOPAY_WITHDRAWAL_SECRET` if you send
payouts. `STEGOPAY_API_URL` is optional (default `https://api.stegopay.com`).

```go
import stegopay "github.com/StegoPay/stegopay-go"

client, err := stegopay.New("", "") // reads the environment
p, err := client.Payments.Create(ctx, stegopay.CreatePaymentParams{AmountUSD: "49.99", OrderID: "o_1"})
// redirect the customer to p.CheckoutURL
// optional: Appearance: map[string]any{"accent": "#2340c7", "theme": "dark"} changes how this checkout looks

// Mark the order paid from the webhook, never from the browser redirect.
http.Handle("/webhooks/stegopay", stegopay.WebhookHandler("", func(r *http.Request, e *stegopay.WebhookEvent) error {
	if e.IsPaid() {
		d, err := e.Payment()
		if err != nil { return err }
		return orders.MarkPaid(*d.OrderID, d.PaymentID) // make this idempotent: events can repeat
	}
	return nil
}))
```

Deposits and payouts:

```go
addr, err := client.Addresses.Get(ctx, "user_42", "USDT-TRON")
w, err := client.Withdrawals.Create(ctx, stegopay.WithdrawalParams{
	WithdrawalID: "wd_1001", Asset: "USDT-TRON", To: "T...", Amount: "25000000", // 25 USDT in base units
}, "") // signed with STEGOPAY_WITHDRAWAL_SECRET, which StegoPay never sees; your signer checks it
```

Using another router? Call `stegopay.VerifyWebhook(rawBody, r.Header, "", nil)` with the raw body bytes.

Going live also needs your own signer: see https://api.stegopay.com/agent.md. MIT licence.
