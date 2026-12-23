package main

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"embed"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"
)

// The console is a page to decide about alerts, and sends notifications. It runs in a container of its own,
// because it needs the network but no permissions, and the sensor the other way round. They share only the socket.

//go:embed web docs/rules.md docs/rules.en.md
var webFiles embed.FS

type consoleOptions struct {
	state, data, listen, address, webhook, format, level, lang string

	updates bool
}

func console(args []string) error {
	var o consoleOptions
	f := flag.NewFlagSet("console", flag.ExitOnError)
	f.StringVar(&o.state, "state", "/state", "`folder` with the socket of the sensor")
	f.StringVar(&o.data, "data", "/data", "`folder` for the key to the page, and for what was notified")
	f.StringVar(&o.listen, "listen", ":8470", "`address` to serve the page on")
	f.StringVar(&o.address, "url", "http://127.0.0.1:8470", "`URL` under which you open the page, for links")
	f.StringVar(&o.webhook, "webhook", os.Getenv("MINI_EDR_WEBHOOK"), "`URL` for notifications; better set in the environment as MINI_EDR_WEBHOOK, since it is a secret")
	f.StringVar(&o.format, "webhook-format", "", "json, slack, discord or telegram (default: by the host of the URL)")
	f.StringVar(&o.level, "notify-level", "high", "notify about alerts from this `severity` on: low, medium or high")
	f.StringVar(&o.lang, "lang", cmp.Or(os.Getenv("MINI_EDR_LANG"), "en"), "language of the notifications: en or zh")
	on, err := updatesWanted(os.Getenv("MINI_EDR_UPDATE_CHECK"))
	if err != nil {
		return err
	}
	f.BoolVar(&o.updates, "update-check", on, "ask GitHub once a day for a new version; also MINI_EDR_UPDATE_CHECK")
	f.Parse(args)
	if f.NArg() > 0 || severities[1] != o.level && !atLeast(o.level, "low") || o.lang != "en" && o.lang != "zh" {
		f.Usage()
		os.Exit(2)
	}
	n, err := newNotifier(o)
	if err != nil {
		return err
	}
	saved, err := loadConsole(o.data)
	if err != nil {
		return err
	}
	c := &consoleServer{consoleOptions: o, saved: saved}
	var notify func(string)
	if n != nil {
		rows := make(chan noticeRow, 10000)
		go n.run(c, rows)
		notify = func(latest string) {
			rows <- noticeRow{Type: "update", Time: time.Now().UTC().Format(time.RFC3339), Host: c.sensorHost(), Version: latest}
		}
	}
	if o.updates {
		c.newest = newUpdates(o.data, notify)
		go c.newest.run()
	}
	log.Printf("open %s/#key=%s", strings.TrimSuffix(o.address, "/"), saved.Key)
	// No limit for writing: the page keeps a request open to get new alerts.
	s := &http.Server{Addr: o.listen, Handler: c.handler(), ReadTimeout: 10 * time.Second, IdleTimeout: 2 * time.Minute, MaxHeaderBytes: 1 << 14}
	return s.ListenAndServe()
}

// consoleState is kept between runs.
type consoleState struct {
	Key  string `json:"key"`
	Run  string `json:"run,omitempty"` // up to where alerts were notified, see watchHead
	Last uint64 `json:"last,omitempty"`

	folder string
}

func loadConsole(folder string) (*consoleState, error) {
	s := &consoleState{folder: folder}
	data, err := os.ReadFile(filepath.Join(folder, "console.json"))
	if err == nil {
		err = json.Unmarshal(data, s)
	} else if errors.Is(err, os.ErrNotExist) {
		err = nil
	}
	if err != nil {
		return nil, err
	}
	if s.Key == "" {
		s.Key = rand.Text()
		err = s.save()
	}
	return s, err
}

func (s *consoleState) save() error {
	data, err := json.Marshal(s)
	if err != nil {
		return err
	}
	return replaceFile(filepath.Join(s.folder, "console.json"), data)
}

type consoleServer struct {
	consoleOptions
	saved  *consoleState
	newest *updates // nil if the check is switched off
}

func (c *consoleServer) handler() http.Handler {
	mux := http.NewServeMux()
	for path, file := range map[string]string{"GET /{$}": "index.html", "GET /app.js": "app.js", "GET /style.css": "style.css"} {
		mux.HandleFunc(path, func(w http.ResponseWriter, r *http.Request) { http.ServeFileFS(w, r, webFiles, "web/"+file) })
	}
	mux.HandleFunc("POST /api/do", c.allowed(c.do))
	mux.HandleFunc("GET /api/watch", c.allowed(c.watch))
	mux.HandleFunc("GET /api/version", c.allowed(func(w http.ResponseWriter, r *http.Request) { sendJSON(w, c.newest.info()) }))
	mux.HandleFunc("GET /api/rules/{lang}", c.allowed(func(w http.ResponseWriter, r *http.Request) {
		name := "docs/rules.en.md"
		if r.PathValue("lang") == "zh" {
			name = "docs/rules.md"
		}
		data, _ := webFiles.ReadFile(name)
		sendJSON(w, ruleTexts(string(data)))
	}))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cache-Control", "no-store")
		mux.ServeHTTP(w, r)
	})
}

// allowed checks the key. It comes in a header and not in a cookie, so that other pages in the browser cannot use it.
func (c *consoleServer) allowed(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), []byte("Bearer "+c.saved.Key)) != 1 {
			http.Error(w, "wrong key", http.StatusUnauthorized)
			return
		}
		next(w, r)
	}
}

func sendJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(v)
}

func (c *consoleServer) ask(r request) (net.Conn, error) {
	conn, err := net.DialTimeout("unix", filepath.Join(c.state, socketName), 5*time.Second)
	if err != nil {
		return nil, err
	}
	if err := json.NewEncoder(conn).Encode(r); err != nil {
		conn.Close()
		return nil, err
	}
	return conn, nil
}

func (c *consoleServer) do(w http.ResponseWriter, r *http.Request) {
	var q request
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxRequest/2)).Decode(&q); err != nil || q.Do == "watch" {
		http.Error(w, "no valid request", http.StatusBadRequest)
		return
	}
	var a json.RawMessage
	conn, err := c.ask(q)
	if err == nil {
		defer conn.Close()
		conn.SetReadDeadline(time.Now().Add(15 * time.Second))
		err = json.NewDecoder(conn).Decode(&a)
	}
	if err != nil {
		log.Printf("no answer from the sensor: %v", err)
		w.WriteHeader(http.StatusBadGateway)
		sendJSON(w, reply{Error: "the sensor does not answer"})
		return
	}
	sendJSON(w, a)
}

// sensorHost asks for the name of the host, for whoever has more than one. It is empty if the sensor does not answer.
func (c *consoleServer) sensorHost() string {
	conn, err := c.ask(request{Do: "status"})
	if err != nil {
		return ""
	}
	defer conn.Close()
	conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	var a reply
	if json.NewDecoder(conn).Decode(&a) != nil || a.Status == nil {
		return ""
	}
	return a.Status.Host
}

// watch passes on what the sensor says, one JSON object per line.
func (c *consoleServer) watch(w http.ResponseWriter, r *http.Request) {
	conn, err := c.ask(request{Do: "watch"})
	if err != nil {
		http.Error(w, "the sensor does not answer", http.StatusBadGateway)
		return
	}
	defer conn.Close()
	defer context.AfterFunc(r.Context(), func() { conn.Close() })()
	w.Header().Set("Content-Type", "application/x-ndjson")
	out := http.NewResponseController(w)
	out.SetReadDeadline(time.Time{}) // ReadTimeout is only for the request
	buffer := make([]byte, 1<<16)
	for {
		n, err := conn.Read(buffer)
		if n > 0 {
			if _, err := w.Write(buffer[:n]); err != nil || out.Flush() != nil {
				return
			}
		}
		if err != nil {
			return
		}
	}
}

var reRuleHead = regexp.MustCompile(`(?m)^### (EDR-\d+)\n`)

// ruleTexts cuts the description of the rules into one piece for each.
func ruleTexts(doc string) map[string]string {
	out := map[string]string{}
	heads := reRuleHead.FindAllStringSubmatchIndex(doc, -1)
	for _, m := range heads {
		text := doc[m[1]:]
		if i := strings.Index(text, "\n##"); i >= 0 {
			text = text[:i]
		}
		out[doc[m[2]:m[3]]] = strings.TrimSpace(text)
	}
	return out
}

// --- notifications ----------------------------------------------------------------------

type notifier struct {
	consoleOptions
	post  func(body []byte) error
	wait  time.Duration // to send alerts of one attack together
	pause time.Duration // between two messages
}

// notice is what the webhook gets as JSON. The command line is left out, because it can hold passwords.
type notice struct {
	Text   string      `json:"text"`
	URL    string      `json:"url"`
	Alerts []noticeRow `json:"alerts"`
	More   int         `json:"more,omitempty"` // left out of Alerts
}

type noticeRow struct {
	Type      string `json:"type"` // alert, response or update
	Time      string `json:"time"`
	Host      string `json:"host"`
	Rule      string `json:"rule,omitempty"`
	Severity  string `json:"severity,omitempty"`
	Reason    string `json:"reason,omitempty"`
	Container string `json:"container,omitempty"`
	Chain     string `json:"chain,omitempty"`
	AlertID   uint64 `json:"alert_id,omitempty"`
	Action    string `json:"action,omitempty"`
	Hold      int    `json:"hold,omitempty"`
	Held      int    `json:"processes_held,omitempty"`
	By        string `json:"by,omitempty"`
	Message   string `json:"message,omitempty"`
	Version   string `json:"version,omitempty"` // the new one, for an update
}

const maxNoticeRows = 10

func newNotifier(o consoleOptions) (*notifier, error) {
	if o.webhook == "" {
		return nil, nil
	}
	u, err := url.Parse(o.webhook)
	if err != nil || u.Host == "" || u.Scheme != "https" && u.Scheme != "http" {
		return nil, errors.New("the URL for notifications is not valid") // it is a secret: do not print it
	}
	if o.format == "" {
		o.format = map[string]string{"hooks.slack.com": "slack", "discord.com": "discord", "discordapp.com": "discord", "api.telegram.org": "telegram"}[u.Hostname()]
	}
	switch o.format {
	case "", "json", "slack", "discord", "telegram":
	default:
		return nil, fmt.Errorf("unknown format %q for notifications", o.format)
	}
	client := &http.Client{Timeout: 15 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return &notifier{consoleOptions: o, wait: 2 * time.Second, pause: 10 * time.Second, post: func(body []byte) error {
		r, err := client.Post(o.webhook, "application/json", bytes.NewReader(body))
		var ue *url.Error
		if errors.As(err, &ue) {
			return ue.Err // without the URL
		} else if err != nil {
			return errors.New("the request failed")
		}
		defer r.Body.Close()
		if r.StatusCode/100 != 2 {
			return fmt.Errorf("the answer was %s", r.Status)
		}
		return nil
	}}, nil
}

func (n *notifier) wants(r noticeRow) bool {
	switch r.Type {
	case "alert":
		return atLeast(r.Severity, n.level)
	case "response": // not what the user has just done
		return r.By != "user" && noticeWords["en"][r.Action] != ""
	}
	return false
}

// run reads from the sensor, and starts again when the connection ends.
func (n *notifier) run(c *consoleServer, rows chan noticeRow) {
	go n.send(rows)
	for {
		if err := n.read(c, rows); err != nil {
			log.Printf("no connection to the sensor, trying again: %v", err)
		}
		time.Sleep(3 * time.Second)
	}
}

func (n *notifier) read(c *consoleServer, rows chan<- noticeRow) error {
	conn, err := c.ask(request{Do: "watch", Run: c.saved.Run, After: c.saved.Last})
	if err != nil {
		return err
	}
	defer conn.Close()
	in := bufio.NewReaderSize(conn, 1<<16)
	line, err := in.ReadBytes('\n')
	var head watchHead
	if err != nil || json.Unmarshal(line, &head) != nil || head.Type != "watch" {
		return fmt.Errorf("no valid answer: %v", err)
	}
	for number := head.Next; ; number++ {
		line, err := in.ReadBytes('\n')
		if err != nil {
			return err
		}
		var r noticeRow
		if json.Unmarshal(line, &r) != nil || !n.wants(r) {
			continue
		}
		c.saved.Run, c.saved.Last = head.Run, number // before it is sent: rather lose one after a crash than repeat it for ever
		if err := c.saved.save(); err != nil {
			log.Printf("warning: %v", err)
		}
		select {
		case rows <- r:
		default: // the receiver is down, and there are 10,000 already
		}
	}
}

func (n *notifier) send(rows <-chan noticeRow) {
	for first := range rows {
		batch, more := []noticeRow{first}, 0
		for end := time.After(n.wait); end != nil; {
			select {
			case r := <-rows:
				if len(batch) < maxNoticeRows || r.Type == "update" { // that one comes once
					batch = append(batch, r)
				} else {
					more++
				}
			case <-end:
				end = nil
			}
		}
		body := n.body(batch, more)
		for try := range 5 {
			err := n.post(body)
			if err == nil {
				break
			}
			log.Printf("warning: notification not sent (attempt %d of 5): %v", try+1, err)
			time.Sleep(n.pause << try)
		}
		time.Sleep(n.pause)
	}
}

var noticeWords = map[string]map[string]string{
	"en": {"paused": "PAUSED until you decide", "resumed": "resumed by somebody else, paused again", "skipped": "NOT paused", "failed": "pausing FAILED", "more": "and %d more", "decide": "Decide", "in": "in", "on": "on", "processes": "processes", "update": "mini-edr %s is available (%s runs %s): %s"},
	"zh": {"paused": "已暫停，等你決定", "resumed": "被其他程式恢復執行，已再次暫停", "skipped": "未暫停", "failed": "暫停失敗", "more": "另有 %d 則", "decide": "查看並決定", "in": "容器", "on": "主機", "processes": "個程序", "update": "mini-edr 有新版 %s（%s 目前是 %s）：%s",
		errService.Error(): "告警對象是服務本身，只能暫停整個容器", errGone.Error(): "程式已經結束"},
}

// body builds the message in the format of the receiver. Names of programs and files come from whoever attacks:
// they must not be able to mention people or to look like a link.
func (n *notifier) body(rows []noticeRow, more int) []byte {
	words := noticeWords[n.lang]
	var lines []string
	update := ""
	for i, r := range rows {
		reason, chain := shorten(printable(r.Reason), 300), shorten(printable(r.Chain), 200)
		rows[i].Reason, rows[i].Chain = reason, chain
		if r.Type == "update" { // not a part of the text, where Discord does not make links
			update = "\n" + fmt.Sprintf(words["update"], r.Version, cmp.Or(printable(r.Host), "mini-edr"), version, releasePage(r.Version))
			continue
		}
		if r.Type == "alert" {
			lines = append(lines, fmt.Sprintf("[%s] %s %s", r.Severity, r.Rule, reason), fmt.Sprintf("    %s | %s %s | %s %s", chain, words["in"], r.Container, words["on"], printable(r.Host)))
			continue
		}
		line := fmt.Sprintf("    → %s", words[r.Action])
		if r.Hold != 0 {
			line += fmt.Sprintf(" (#%d", r.Hold)
			if r.Held > 0 {
				line += fmt.Sprintf(", %d %s", r.Held, words["processes"])
			}
			line += ")"
		} else if r.Message != "" {
			line += ": " + cmp.Or(words[r.Message], printable(r.Message))
		}
		lines = append(lines, line)
	}
	if more > 0 {
		lines = append(lines, fmt.Sprintf(words["more"], more))
	}
	text, link := strings.Join(lines, "\n"), strings.TrimPrefix(update, "\n")
	if text != "" {
		link = "\n" + words["decide"] + ": " + n.address + update
	}
	var v any
	switch n.format {
	case "slack":
		v = map[string]any{"text": strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;").Replace(text + link), "mrkdwn": false, "unfurl_links": false}
	case "discord": // 2,000 characters at most
		if text != "" {
			text = "```\n" + shorten(strings.ReplaceAll(text, "```", "'''"), max(0, 1980-utf8.RuneCountInString(link))) + "\n```"
		}
		v = map[string]any{"content": text + link, "allowed_mentions": map[string]any{"parse": []string{}}}
	case "telegram": // 4,096 at most; the chat is a part of the URL
		v = map[string]any{"text": shorten(text, 3800) + link, "disable_web_page_preview": true}
	default:
		v = notice{Text: text + link, URL: n.address, Alerts: rows, More: more}
	}
	b := new(bytes.Buffer)
	e := json.NewEncoder(b)
	e.SetEscapeHTML(false)
	e.Encode(v)
	return b.Bytes()
}
