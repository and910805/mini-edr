package main

import (
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestUpdates(t *testing.T) {
	logged := new(strings.Builder)
	log.SetOutput(logged)
	defer log.SetOutput(os.Stderr)
	var asked []*http.Request
	to, status := "", http.StatusFound
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked = append(asked, r)
		if to != "" {
			w.Header().Set("Location", to)
		}
		w.WriteHeader(status)
	}))
	defer s.Close()
	folder, told := t.TempDir(), []string{}
	start := func(have string) *updates {
		u := newUpdates(folder, func(v string) { told = append(told, v) })
		u.page, u.have = s.URL+"/releases", have
		return u
	}
	const at = "https://github.com/and910805/mini-edr/releases/tag/v"

	u := start("0.9.0")
	to = at + "0.9.0"
	if err := u.check(); err != nil || u.info().Latest != "" || len(told) != 0 {
		t.Error("the newest already:", err, u.info(), told)
	}
	to = at + "0.10.0" // not smaller than 0.9.0
	for range 2 {
		if err := u.check(); err != nil || u.info() != (versionInfo{"dev", "0.10.0", at + "0.10.0"}) {
			t.Error("a new one:", err, u.info())
		}
	}
	if err := start("0.9.0").check(); err != nil || !slices.Equal(told, []string{"0.10.0"}) {
		t.Error("told once, also after a restart:", err, told)
	}
	to = at + "1.0.0"
	if u.check(); !slices.Equal(told, []string{"0.10.0", "1.0.0"}) {
		t.Error("the next one:", told)
	}
	if n := strings.Count(logged.String(), "is available"); n != 3 {
		t.Errorf("logged %d times: %s", n, logged)
	}
	if r := asked[0]; r.Method != "HEAD" || r.URL.String() != "/releases/latest" || r.UserAgent() != "mini-edr" || strings.Contains(strings.Join(r.Header["User-Agent"], ""), "0.9") {
		t.Error(r.Method, r.URL, r.Header)
	}

	// The user went on to it, or the release was taken back.
	if u := start("1.0.0"); u.check() != nil || u.info().Latest != "" {
		t.Error(u.info())
	}
	to = at + "0.9.0"
	if u.check(); u.info().Latest != "" {
		t.Error("taken back:", u.info())
	}

	// Nothing but a version is taken over.
	told = nil
	for _, x := range []string{"", at, at + "2.0", at + "2.0.0-rc1", at + "2.0.0/../../x", at + "2.0.0?x=<b>", at + "99999999.0.0", "https://github.com/login"} {
		to = x
		if err := u.check(); err == nil || u.info().Latest != "" || len(told) != 0 {
			t.Errorf("%q: %v %v %v", x, err, u.info(), told)
		}
	}
	to, status = "", 503
	if err := u.check(); err == nil || !strings.Contains(err.Error(), "503") {
		t.Error(err)
	}
	os.WriteFile(filepath.Join(folder, "updates.json"), []byte("{"), 0o600)
	if to, status = at+"2.0.0", 302; u.check() != nil || !slices.Equal(told, []string{"2.0.0"}) {
		t.Error("after damage:", told)
	}

	// An own build without a number does not ask.
	n := len(asked)
	log.SetOutput(io.Discard)
	done := make(chan bool)
	go func() { start("dev").run(); close(done) }()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Error("still running")
	}
	if len(asked) != n {
		t.Error("asked without a version")
	}
}

func TestUpdatesWanted(t *testing.T) {
	for s, want := range map[string]bool{"": true, "true": true, "1": true, "false": false, "0": false, "No": false, " off ": false} {
		if got, err := updatesWanted(s); err != nil || got != want {
			t.Errorf("%q: %v %v", s, got, err)
		}
	}
	if on, err := updatesWanted("never"); on || err == nil {
		t.Error("a word that nobody understands must not leave it on")
	}
}
