// Package sink delivers events to Slack, Telegram, webhooks and the standard output
package sink

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf16"

	"github.com/devlab-rwa/rwa-watch/internal/netfail"
	"github.com/devlab-rwa/rwa-watch/pkg/config"
	"github.com/devlab-rwa/rwa-watch/pkg/event"
)

// Sender delivers one event. Its errors never contain addresses or tokens of the recipient.
type Sender interface {
	Send(ctx context.Context, e event.Event) error
}

// LimitError means the service asks to wait
type LimitError struct{ Wait time.Duration }

func (e LimitError) Error() string { return "the service limits how often it takes messages" }

// New builds the sender of a recipient
func New(r config.Recipient, stdout io.Writer) (Sender, error) {
	switch r.Type {
	case "stdout":
		return &writer{w: stdout, json: r.Format == "json"}, nil
	case "slack":
		return slack(r.URL), nil
	case "telegram":
		return telegram{"https://api.telegram.org/bot" + url.PathEscape(r.Token) + "/sendMessage", r.Chat}, nil
	case "webhook":
		return webhook{r.URL, []byte(r.Secret)}, nil
	}
	return nil, fmt.Errorf("unknown recipient type %q", r.Type)
}

type writer struct {
	mu   sync.Mutex
	w    io.Writer
	json bool
}

func (s *writer) Send(_ context.Context, e event.Event) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return Print(s.w, e, s.json)
}

// Print writes an event as text with an empty line after it or as one line of JSON
func Print(w io.Writer, e event.Event, asJSON bool) error {
	if !asJSON {
		_, err := fmt.Fprintf(w, "%s\n\n", e.Text())
		return err
	}
	raw, err := json.Marshal(e)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintln(w, printable(string(raw)))
	return err
}

// printable escapes characters of JSON that could control a terminal
func printable(s string) string {
	var b strings.Builder
	for _, r := range s {
		if unicode.IsPrint(r) {
			b.WriteRune(r)
			continue
		}
		for _, c := range utf16.Encode([]rune{r}) {
			fmt.Fprintf(&b, "%cu%04x", '\\', c)
		}
	}
	return b.String()
}

var client = &http.Client{
	Timeout:       20 * time.Second,
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
}

// post sends a message. explain takes a reason out of an answer; without it only the status is named,
// because the answer can repeat the address.
func post(ctx context.Context, address string, body []byte, header map[string]string, explain func([]byte) string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, address, bytes.NewReader(body))
	if err != nil {
		return errors.New("the address of the recipient is not valid")
	}
	req.Header.Set("Content-Type", "application/json")
	for k, v := range header {
		req.Header.Set(k, v)
	}
	resp, err := client.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return errors.New("the service did not answer: " + netfail.Reason(err))
	}
	defer resp.Body.Close()
	answer, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if resp.StatusCode == http.StatusTooManyRequests {
		return LimitError{retryAfter(resp.Header.Get("Retry-After"), answer)}
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		reason := ""
		if explain != nil {
			reason = explain(answer)
		}
		if reason != "" {
			reason = ": " + event.Clean(reason, 200)
		}
		return fmt.Errorf("the service answered with HTTP status %d%s", resp.StatusCode, reason)
	}
	return nil
}

func retryAfter(header string, body []byte) time.Duration {
	var telegram struct {
		Parameters struct {
			RetryAfter int `json:"retry_after"`
		} `json:"parameters"`
	}
	n, err := strconv.Atoi(header)
	if err != nil && json.Unmarshal(body, &telegram) == nil {
		n = telegram.Parameters.RetryAfter
	}
	return time.Duration(min(max(n, 1), 3600)) * time.Second
}

func encode(v any) []byte {
	raw, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return raw
}

type slack string

var escape = strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;")

func (s slack) Send(ctx context.Context, e event.Event) error {
	// Escaped text cannot mention people or hide a link
	return post(ctx, string(s), encode(map[string]any{"text": escape.Replace(e.Text()), "mrkdwn": false, "unfurl_links": false, "unfurl_media": false}), nil, slackReason)
}

var slackCode = regexp.MustCompile("^[a-z_]{1,60}$")

// slackReason passes only codes such as invalid_payload
func slackReason(answer []byte) string { return string(slackCode.Find(answer)) }

type telegram struct{ address, chat string }

func (t telegram) Send(ctx context.Context, e event.Event) error {
	text := e.Text()
	// Preformatted text has no mentions, commands or links
	whole := []map[string]any{{"type": "pre", "offset": 0, "length": len(utf16.Encode([]rune(text)))}}
	return post(ctx, t.address, encode(map[string]any{"chat_id": t.chat, "text": text, "entities": whole, "link_preview_options": map[string]bool{"is_disabled": true}}), nil,
		func(answer []byte) string {
			var reply struct {
				Description string `json:"description"`
			}
			_ = json.Unmarshal(answer, &reply)
			return reply.Description
		})
}

type webhook struct {
	address string
	secret  []byte
}

// Headers of a webhook call
const (
	HeaderID        = "X-RWA-Watch-Id"
	HeaderTimestamp = "X-RWA-Watch-Timestamp"
	HeaderSignature = "X-RWA-Watch-Signature"
)

// Sign is the HMAC-SHA256 of the timestamp, a dot and the body
func Sign(secret []byte, timestamp string, body []byte) string {
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(timestamp + "."))
	mac.Write(body)
	return "sha256=" + hex.EncodeToString(mac.Sum(nil))
}

func (w webhook) Send(ctx context.Context, e event.Event) error {
	body, now := encode(e), strconv.FormatInt(time.Now().Unix(), 10)
	return post(ctx, w.address, body, map[string]string{HeaderID: e.ID, HeaderTimestamp: now, HeaderSignature: Sign(w.secret, now, body)}, nil)
}
