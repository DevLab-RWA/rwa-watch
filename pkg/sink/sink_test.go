package sink

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/devlab-rwa/rwa-watch/pkg/config"
	"github.com/devlab-rwa/rwa-watch/pkg/event"
)

// The summary ends with an escape code and a character that reverses the text
var sample = event.Event{Schema: event.Schema, ID: "5", Target: "gold", Rule: "upgrade", Severity: event.High, Summary: "<!channel> & \x1b[31m\xe2\x80\xae", Evidence: event.None}

type request struct {
	header http.Header
	body   []byte
}

func server(t *testing.T, status int, header map[string]string, answer string) (string, *request) {
	got := &request{}
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got.header = r.Header
		got.body, _ = io.ReadAll(r.Body)
		for k, v := range header {
			w.Header().Set(k, v)
		}
		w.WriteHeader(status)
		io.WriteString(w, answer)
	}))
	t.Cleanup(s.Close)
	return s.URL, got
}

func TestSlackAndTelegram(t *testing.T) {
	address, got := server(t, 200, nil, "ok")
	if err := slack(address).Send(context.Background(), sample); err != nil {
		t.Fatal(err)
	}
	var message map[string]any
	if err := json.Unmarshal(got.body, &message); err != nil {
		t.Fatal(err)
	}
	if text := message["text"].(string); !strings.Contains(text, "&lt;!channel&gt; &amp; ?[31m?") {
		t.Errorf("%q", text)
	}
	if err := (telegram{address + "/bot1:a/sendMessage", "42"}).Send(context.Background(), sample); err != nil {
		t.Fatal(err)
	}
	message = nil
	if err := json.Unmarshal(got.body, &message); err != nil {
		t.Fatal(err)
	}
	if message["chat_id"] != "42" || message["parse_mode"] != nil || !strings.Contains(message["text"].(string), "[HIGH] gold: upgrade") {
		t.Errorf("%v", message)
	}
}

func TestWebhook(t *testing.T) {
	address, got := server(t, 204, nil, "")
	s, err := New(config.Recipient{Type: "webhook", URL: address, Secret: "key"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Send(context.Background(), sample); err != nil {
		t.Fatal(err)
	}
	if want := Sign([]byte("key"), got.header.Get(HeaderTimestamp), got.body); got.header.Get(HeaderSignature) != want || got.header.Get(HeaderID) != "5" {
		t.Errorf("%v", got.header)
	}
	// printf '1.{}' | openssl dgst -sha256 -hmac key
	if s := Sign([]byte("key"), "1", []byte("{}")); s != "sha256=1ba6b8171186efc613e8bcc0cbdab2748f24984d7c5a84faa2637afa0e40d224" {
		t.Error(s)
	}
}

func TestFailures(t *testing.T) {
	const secret = "s3cret"
	send := func(address string) error { return slack(address+"/"+secret).Send(context.Background(), sample) }
	address, _ := server(t, 403, nil, "invalid_token\x1b")
	redirect, _ := server(t, 302, map[string]string{"Location": address}, "")
	for _, a := range []string{address, redirect, "http://127.0.0.1:1", "http://bad host"} {
		if err := send(a); err == nil || strings.Contains(err.Error(), secret) || strings.Contains(err.Error(), "\x1b") {
			t.Errorf("%s: %v", a, err)
		}
	}
	slow, _ := server(t, 429, map[string]string{"Retry-After": "7"}, "")
	telegram, _ := server(t, 429, nil, `{"ok":false,"parameters":{"retry_after":9}}`)
	for a, want := range map[string]time.Duration{slow: 7 * time.Second, telegram: 9 * time.Second} {
		var limit LimitError
		if err := send(a); !errors.As(err, &limit) || limit.Wait != want {
			t.Errorf("%v", err)
		}
	}
}

func TestErrorsHideTheRecipient(t *testing.T) {
	echo, _ := server(t, 404, nil, "Cannot POST /hook/s3cret")
	for _, a := range []string{echo + "/hook/s3cret", "https://s3cret.invalid/hook"} {
		for _, s := range []Sender{slack(a), telegram{a, "1"}, webhook{a, nil}} {
			if err := s.Send(context.Background(), sample); err == nil || strings.Contains(err.Error(), "s3cret") {
				t.Errorf("%v", err)
			}
		}
	}
	chat, _ := server(t, 400, nil, `{"ok":false,"description":"Bad Request: chat not found"}`)
	if err := (telegram{chat, "1"}).Send(context.Background(), sample); err == nil || !strings.Contains(err.Error(), "chat not found") {
		t.Errorf("%v", err)
	}
}

func TestPrintEscapes(t *testing.T) {
	e := sample
	e.After = map[string]any{"uri": string([]rune{0x9b, 0x202e, 0x1f600, 0xe0001})}
	var b bytes.Buffer
	if err := Print(&b, e, true); err != nil {
		t.Fatal(err)
	}
	var back event.Event
	if err := json.Unmarshal(b.Bytes(), &back); err != nil || back.After["uri"] != e.After["uri"] {
		t.Errorf("%v %q", err, b.String())
	}
	if strings.ContainsAny(b.String(), string([]rune{0x9b, 0x202e, 0xe0001})) {
		t.Errorf("%q", b.String())
	}
}

func TestPrint(t *testing.T) {
	var b bytes.Buffer
	if err := Print(&b, sample, true); err != nil || strings.Count(b.String(), "\n") != 1 || !json.Valid(b.Bytes()) {
		t.Errorf("%v %q", err, b.String())
	}
	b.Reset()
	if err := Print(&b, sample, false); err != nil || strings.Contains(b.String(), "\x1b") {
		t.Errorf("%v %q", err, b.String())
	}
}
