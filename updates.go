package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

// The console tells when a new version is out. It only tells: installing it is up to the user, see update.sh.

const releases = "https://github.com/and910805/mini-edr/releases"

// updates asks for the newest version once a day.
type updates struct {
	page   string // address of the releases
	have   string // the running version
	folder string // for what was notified
	latest atomic.Pointer[string]
	client *http.Client
	every  time.Duration
	again  time.Duration // after a failure
	notify func(version string)
}

func newUpdates(folder string, notify func(string)) *updates {
	return &updates{page: releases, have: version, folder: folder, every: 24 * time.Hour, again: time.Hour, notify: notify,
		client: &http.Client{Timeout: 30 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
}

// updatesWanted reads the switch for the check. A word that nobody understands must not leave it on.
func updatesWanted(s string) (bool, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", "1", "true", "yes", "on":
		return true, nil
	case "0", "false", "no", "off":
		return false, nil
	}
	return false, fmt.Errorf("MINI_EDR_UPDATE_CHECK wants true or false, not %q", s)
}

func (u *updates) run() {
	if parseVersion(u.have) == nil {
		log.Printf("new versions are not looked for, because this build has no version number (%s)", u.have)
		return
	}
	for {
		wait := u.every
		if err := u.check(); err != nil {
			log.Printf("warning: could not ask for a new version, trying again in %v: %v", u.again, err)
			wait = u.again
		}
		time.Sleep(wait)
	}
}

func (u *updates) check() error {
	latest, err := u.ask()
	if err != nil {
		return err
	}
	if !newer(latest, u.have) {
		u.latest.Store(nil)
		return nil
	}
	if old := u.latest.Swap(&latest); old == nil || *old != latest {
		log.Printf("version %s is available, this is %s: %s", latest, u.have, releasePage(latest))
	}
	if u.notify == nil {
		return nil
	}
	// Once for each version, also after a restart.
	file := filepath.Join(u.folder, "updates.json")
	var told struct {
		Version string `json:"version"`
	}
	data, err := os.ReadFile(file)
	if err == nil {
		json.Unmarshal(data, &told) // a damaged file is written again
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if told.Version == latest {
		return nil
	}
	told.Version = latest
	data, _ = json.Marshal(told)
	if err := replaceFile(file, data); err != nil { // before it is sent: rather lose one than repeat it
		return err
	}
	u.notify(latest)
	return nil
}

var reRelease = regexp.MustCompile(`/releases/tag/v(\d{1,6}\.\d{1,6}\.\d{1,6})$`)

// ask gets the number of the newest release. GitHub answers with a redirect to its page, so there is nothing to
// decode, and nothing but the number is taken over. The request does not say which version runs here.
func (u *updates) ask() (string, error) {
	q, err := http.NewRequest(http.MethodHead, u.page+"/latest", nil)
	if err != nil {
		return "", err
	}
	q.Header.Set("User-Agent", "mini-edr")
	r, err := u.client.Do(q)
	if err != nil {
		return "", err
	}
	r.Body.Close()
	m := reRelease.FindStringSubmatch(r.Header.Get("Location"))
	if m == nil {
		return "", fmt.Errorf("the answer was %s, without a version", r.Status)
	}
	return m[1], nil
}

func releasePage(version string) string { return releases + "/tag/v" + version }

func parseVersion(s string) []int {
	parts := strings.Split(s, ".")
	if len(parts) != 3 {
		return nil
	}
	var out []int
	for _, p := range parts {
		n, err := strconv.ParseUint(p, 10, 31)
		if err != nil {
			return nil
		}
		out = append(out, int(n))
	}
	return out
}

func newer(a, b string) bool {
	x, y := parseVersion(a), parseVersion(b)
	if x == nil || y == nil {
		return false
	}
	for i := range x {
		if x[i] != y[i] {
			return x[i] > y[i]
		}
	}
	return false
}

// versionInfo is what the page shows.
type versionInfo struct {
	Version string `json:"version"`
	Latest  string `json:"latest,omitempty"` // only if it is newer
	Page    string `json:"page,omitempty"`
}

func (u *updates) info() versionInfo {
	v := versionInfo{Version: version}
	if u != nil {
		if latest := u.latest.Load(); latest != nil {
			v.Latest, v.Page = *latest, releasePage(*latest)
		}
	}
	return v
}
