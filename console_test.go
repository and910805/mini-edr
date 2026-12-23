package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"testing"
	"time"
)

// sensor answers like the real one, and notes the requests.
func sensor(t *testing.T) (folder string, c *Control, asked chan request) {
	folder = t.TempDir()
	c, err := listen(folder, -1)
	if err != nil {
		t.Fatal(err)
	}
	asked = make(chan request, 10)
	go func() {
		for r := range c.requests {
			r.reply <- reply{OK: true, Message: "x"}
			r.reply = nil
			asked <- r
		}
	}()
	return folder, c, asked
}

func TestConsole(t *testing.T) {
	folder, control, asked := sensor(t)
	data := t.TempDir()
	saved, err := loadConsole(data)
	if err != nil || len(saved.Key) < 20 {
		t.Fatal(err, saved)
	}
	if again, err := loadConsole(data); err != nil || again.Key != saved.Key {
		t.Error("the key changed after a restart:", err)
	}
	c := &consoleServer{consoleOptions: consoleOptions{state: folder}, saved: saved}
	s := httptest.NewUnstartedServer(c.handler())
	s.Config.ReadTimeout = 300 * time.Millisecond
	s.Start()
	defer s.Close()
	get := func(method, path, key, body string) (int, string) {
		r, _ := http.NewRequest(method, s.URL+path, strings.NewReader(body))
		if key != "" {
			r.Header.Set("Authorization", "Bearer "+key)
		}
		a, err := http.DefaultClient.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		defer a.Body.Close()
		if h := a.Header.Get("Content-Security-Policy"); !strings.Contains(h, "default-src 'none'") || strings.Contains(h, "unsafe") {
			t.Errorf("%s: %q", path, h)
		}
		text, _ := io.ReadAll(a.Body)
		return a.StatusCode, string(text)
	}
	for _, path := range []string{"/", "/app.js", "/style.css"} {
		if code, text := get("GET", path, "", ""); code != 200 || len(text) < 500 || strings.Contains(text, saved.Key) {
			t.Error(path, code, len(text))
		}
	}
	for _, key := range []string{"", "x", saved.Key + "x", strings.ToLower(saved.Key)} {
		for _, x := range [][2]string{{"POST", "/api/do"}, {"GET", "/api/watch"}, {"GET", "/api/version"}, {"GET", "/api/rules/en"}} {
			if code, _ := get(x[0], x[1], key, `{"do":"kill","hold":1}`); code != http.StatusUnauthorized {
				t.Errorf("%s with the key %q: %d", x[1], key, code)
			}
		}
	}
	if len(asked) != 0 {
		t.Error("a request without the key reached the sensor")
	}
	for body, want := range map[string]int{`{"do":"release","hold":3,"allow":true,"why":"a"}`: 200, `{"do":"watch"}`: 400, `x`: 400, `{"do":"allow","why":"` + strings.Repeat("a", maxRequest) + `"}`: 400} {
		if code, text := get("POST", "/api/do", saved.Key, body); code != want || code == 200 && text != `{"ok":true,"message":"x"}`+"\n" {
			t.Errorf("%.40s: %d %s", body, code, text)
		}
	}
	if r := <-asked; r.Do != "release" || r.Hold != 3 || !r.Allow || r.Why != "a" || len(asked) != 0 {
		t.Errorf("%+v", r)
	}
	if code, text := get("GET", "/api/version", saved.Key, ""); code != 200 || text != `{"version":"dev"}`+"\n" {
		t.Error("without the check:", code, text)
	}
	if code, _ := get("GET", "/web/app.js", "", ""); code != 404 {
		t.Error("other files:", code)
	}

	// Lines arrive at once, also long after the request.
	r, _ := http.NewRequest("GET", s.URL+"/api/watch", nil)
	r.Header.Set("Authorization", "Bearer "+saved.Key)
	a, err := http.DefaultClient.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Body.Close()
	d := json.NewDecoder(a.Body)
	var head watchHead
	if err := d.Decode(&head); err != nil || head.Type != "watch" {
		t.Fatal(head, err)
	}
	time.Sleep(600 * time.Millisecond)
	control.hub.send([]byte("{\"type\":\"alert\"}\n"))
	if err := d.Decode(&head); err != nil || head.Type != "alert" {
		t.Error(head, err)
	}

	c.state = t.TempDir()
	log.SetOutput(io.Discard)
	defer log.SetOutput(os.Stderr)
	if code, text := get("POST", "/api/do", saved.Key, `{"do":"status"}`); code != http.StatusBadGateway || !strings.Contains(text, "does not answer") {
		t.Error("without a sensor:", code, text)
	}
}

// Every rule is explained on the page, in both languages.
func TestRuleTexts(t *testing.T) {
	for _, name := range []string{"docs/rules.md", "docs/rules.en.md"} {
		data, err := webFiles.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		texts := ruleTexts(string(data))
		for i := 1; i <= 29; i++ {
			if id := fmt.Sprintf("EDR-%03d", i); len(texts[id]) < 40 || strings.Contains(texts[id], "\n#") {
				t.Errorf("%s: %s: %.200q", name, id, texts[id])
			}
		}
	}
}

// A new version is named once, so it must not become a part of "and 3 more".
func TestUpdateInBurst(t *testing.T) {
	sent := make(chan []byte, 9)
	n := &notifier{consoleOptions: consoleOptions{format: "discord", lang: "zh", address: "https://" + strings.Repeat("x", 200)}, wait: 50 * time.Millisecond,
		post: func(b []byte) error { sent <- b; return nil }}
	rows := make(chan noticeRow, 99)
	for range maxNoticeRows + 3 {
		rows <- noticeRow{Type: "alert", Rule: "EDR-001", Severity: "high", Reason: strings.Repeat("r", 400), Chain: strings.Repeat("c", 400)}
	}
	rows <- noticeRow{Type: "update", Version: "9.8.7", Host: strings.Repeat("h", 64)}
	go n.send(rows)
	defer close(rows)
	select {
	case b := <-sent:
		var got struct{ Content string }
		if json.Unmarshal(b, &got) != nil || !strings.HasSuffix(got.Content, releasePage("9.8.7")) || len([]rune(got.Content)) > 2000 {
			t.Errorf("%d characters: %s", len([]rune(got.Content)), got.Content)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("nothing was sent")
	}
}

func TestNotice(t *testing.T) {
	alert := noticeRow{Type: "alert", Host: "h", Rule: "EDR-003", Severity: "high", Reason: "```@everyone <!channel>\n\u202e", Container: "c", Chain: "a > b", AlertID: 4}
	rows := func() []noticeRow {
		return []noticeRow{alert, {Type: "response", Action: "paused", Hold: 2, Held: 3}, {Type: "response", Action: "skipped", Message: errService.Error()}}
	}
	for _, format := range []string{"json", "slack", "discord", "telegram"} {
		for _, lang := range []string{"en", "zh"} {
			n := &notifier{consoleOptions: consoleOptions{format: format, lang: lang, address: "http://x:1"}}
			var got map[string]any
			if err := json.Unmarshal(n.body(rows(), 5), &got); err != nil {
				t.Fatal(err)
			}
			text, _ := got["text"].(string)
			if format == "discord" {
				text, _ = got["content"].(string)
				if strings.Count(text, "```") != 2 || got["allowed_mentions"] == nil {
					t.Errorf("discord: %q", text)
				}
			}
			if format == "slack" && strings.Contains(text, "<!") {
				t.Errorf("slack: %q", text)
			}
			want := map[string]string{"en": "PAUSED until you decide (#2, 3 processes)", "zh": "已暫停，等你決定 (#2, 3 個程序)"}[lang]
			if !strings.Contains(text, want) || !strings.Contains(text, "http://x:1") || !strings.Contains(text, "EDR-003") || strings.ContainsAny(text, "\u202e") {
				t.Errorf("%s %s: %q", format, lang, text)
			}
			long := slices.Repeat([]noticeRow{{Type: "alert", Severity: "high", Rule: "EDR-001", Reason: strings.Repeat("語", 400), Chain: strings.Repeat("x", 400)}}, maxNoticeRows)
			body := map[string]any{}
			json.Unmarshal(n.body(long, 0), &body)
			if text, _ := body["content"].(string); format == "discord" && len([]rune(text)) > 2000 {
				t.Error("discord allows 2,000 characters:", len([]rune(text)))
			}
			if text, _ := body["text"].(string); format == "telegram" && len([]rune(text)) > 4096 {
				t.Error("telegram allows 4,096 characters:", len([]rune(text)))
			}
		}
	}
	// A new version alone, and together with an alert. Its address must be a link, so it stays outside the code of Discord.
	for _, format := range []string{"json", "slack", "discord", "telegram"} {
		n := &notifier{consoleOptions: consoleOptions{format: format, lang: "en", address: "http://x:1"}}
		for i, rows := range [][]noticeRow{{{Type: "update", Version: "9.8.7", Host: "a<b"}}, {alert, {Type: "update", Version: "9.8.7", Host: "a<b"}}} {
			var got map[string]any
			json.Unmarshal(n.body(rows, 0), &got)
			text, _ := got["text"].(string)
			if format == "discord" {
				text, _ = got["content"].(string)
			}
			line := text[strings.LastIndex(text, "\n")+1:]
			host := map[bool]string{true: "a&lt;b", false: "a<b"}[format == "slack"]
			if line != "mini-edr 9.8.7 is available ("+host+" runs dev): https://github.com/and910805/mini-edr/releases/tag/v9.8.7" {
				t.Errorf("%s: %q", format, text)
			}
			if alone := i == 0; alone && line != text || alone == strings.Contains(text, "http://x:1") {
				t.Errorf("%s: %q", format, text)
			}
		}
	}
	for url, want := range map[string]string{"https://hooks.slack.com/x": "slack", "https://discord.com/x": "discord", "https://api.telegram.org/x": "telegram", "https://example.com/x": ""} {
		if n, err := newNotifier(consoleOptions{webhook: url}); err != nil || n.format != want {
			t.Error(url, err)
		}
	}
	for _, url := range []string{"example.com/secret", "ftp://example.com/secret", "https://%zz/secret"} {
		if _, err := newNotifier(consoleOptions{webhook: url}); err == nil || strings.Contains(err.Error(), "secret") {
			t.Error(url, err)
		}
	}
}

// Notifications arrive together, are tried again, and are not repeated after a restart.
func TestNotifier(t *testing.T) {
	folder, control, _ := sensor(t)
	data := t.TempDir()
	logged := new(bytes.Buffer)
	log.SetOutput(logged)
	defer log.SetOutput(os.Stderr)
	posts := make(chan notice, 10)
	start := func(failures int) *consoleServer {
		saved, err := loadConsole(data)
		if err != nil {
			t.Fatal(err)
		}
		c := &consoleServer{consoleOptions: consoleOptions{state: folder}, saved: saved}
		n := &notifier{consoleOptions: consoleOptions{level: "high", lang: "en"}, wait: 200 * time.Millisecond, pause: time.Millisecond, post: func(body []byte) error {
			if failures--; failures >= 0 {
				return errors.New("down")
			}
			var got notice
			json.Unmarshal(body, &got)
			posts <- got
			return nil
		}}
		rows := make(chan noticeRow, 10)
		go n.send(rows)
		go n.read(c, rows)
		return c
	}
	send := func(line string) { control.hub.send([]byte(line + "\n")) }
	expect := func(what string, ids ...uint64) {
		t.Helper()
		select {
		case got := <-posts:
			var have []uint64
			for _, r := range got.Alerts {
				have = append(have, r.AlertID)
			}
			if !slices.Equal(have, ids) {
				t.Errorf("%s: %v, want %v", what, have, ids)
			}
		case <-time.After(3 * time.Second):
			t.Errorf("%s: nothing", what)
		}
	}
	send(`{"type":"alert","severity":"high","alert_id":1,"args":["--password","x"]}`)
	send(`{"type":"alert","severity":"medium","alert_id":2}`)
	send(`{"type":"response","action":"paused","by":"EDR-003","alert_id":3}`)
	send(`{"type":"response","action":"paused","by":"user","alert_id":4}`)
	start(2)
	expect("together, after two failures", 1, 3)
	if s := logged.String(); strings.Count(s, "not sent") != 2 {
		t.Error("failures:", s)
	}
	send(`{"type":"alert","severity":"high","alert_id":5}`)
	expect("later", 5)
	start(0)
	send(`{"type":"alert","severity":"critical","alert_id":6}`)
	got := map[uint64]int{}
	for range 2 { // both read it now
		for _, r := range (<-posts).Alerts {
			got[r.AlertID]++
		}
	}
	if len(got) != 1 || got[6] != 2 {
		t.Error("after a restart:", got)
	}
}
