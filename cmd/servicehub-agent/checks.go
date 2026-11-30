package main

// Readiness / stopped checks.
//
// When a service with a ready check starts, the agent runs a monitor for it:
// it polls the check until it passes (health "starting" -> "ready"), keeps
// polling afterwards (3 failures in a row -> "unhealthy"), and resets to
// "starting" whenever systemd restarts the process. A service that doesn't
// pass within the timeout is "timeout" (and still becomes "ready" if the
// check passes later).
//
// The check definitions are kept in /run/servicehub/units/<name>.json, so a
// restarted agent picks its monitors up again, and they vanish on reboot
// together with the transient units themselves.

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/haystack-meme/servicehub/internal/proto"
)

const runDir = "/run/servicehub/units"

// unitMeta is what the agent remembers about a running unit.
type unitMeta struct {
	Ready   *proto.Check `json:"ready,omitempty"`
	Stopped *proto.Check `json:"stopped,omitempty"`
	User    string       `json:"user"`
	Workdir string       `json:"workdir,omitempty"`
}

func metaPath(name string) string { return filepath.Join(runDir, name+".json") }

func saveMeta(name string, m unitMeta) error {
	if err := os.MkdirAll(runDir, 0o700); err != nil {
		return err
	}
	b, _ := json.Marshal(m)
	return os.WriteFile(metaPath(name), b, 0o600)
}

func loadMeta(name string) (unitMeta, bool) {
	var m unitMeta
	b, err := os.ReadFile(metaPath(name))
	if err != nil || json.Unmarshal(b, &m) != nil {
		return m, false
	}
	return m, true
}

// ---- running a check ----

var checkHTTP = &http.Client{
	Timeout: 5 * time.Second,
	Transport: &http.Transport{
		TLSClientConfig:   &tls.Config{InsecureSkipVerify: true}, // local probe of the service itself
		DisableKeepAlives: true,
	},
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
}

func checkURL(u string) string {
	if strings.HasPrefix(u, ":") {
		port, path, _ := strings.Cut(u[1:], "/")
		return "http://127.0.0.1:" + port + "/" + path
	}
	return u
}

// probe runs c once. For a ready check nil = ready; with stopped=true,
// nil = stopped (HTTP/TCP: nothing answers; Cmd: exit 0 either way).
func probe(ctx context.Context, c *proto.Check, m unitMeta, stopped bool) error {
	switch {
	case c.HTTP != "":
		req, err := http.NewRequestWithContext(ctx, "GET", checkURL(c.HTTP), nil)
		if err != nil {
			return err
		}
		resp, err := checkHTTP.Do(req)
		if stopped {
			if err != nil {
				return nil
			}
			resp.Body.Close()
			return fmt.Errorf("%s still answers (HTTP %d)", checkURL(c.HTTP), resp.StatusCode)
		}
		if err != nil {
			return fmt.Errorf("%s: %s", checkURL(c.HTTP), shortNetErr(err))
		}
		resp.Body.Close()
		if resp.StatusCode < 200 || resp.StatusCode >= 400 {
			return fmt.Errorf("%s: HTTP %d", checkURL(c.HTTP), resp.StatusCode)
		}
		return nil
	case c.TCP != 0:
		addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(c.TCP))
		conn, err := (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, "tcp", addr)
		if stopped {
			if err != nil {
				return nil
			}
			conn.Close()
			return fmt.Errorf("port %d still accepts connections", c.TCP)
		}
		if err != nil {
			return fmt.Errorf("port %d: %s", c.TCP, shortNetErr(err))
		}
		conn.Close()
		return nil
	case c.Cmd != "":
		return runAsUser(ctx, c.Cmd, m)
	}
	return errors.New("empty check")
}

func shortNetErr(err error) string {
	s := err.Error()
	switch {
	case strings.Contains(s, "connection refused"):
		return "connection refused"
	case strings.Contains(s, "timeout"), strings.Contains(s, "deadline"):
		return "timed out"
	}
	return s
}

// runAsUser runs a shell snippet as the service's user (10 s limit).
func runAsUser(ctx context.Context, script string, m unitMeta) error {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/bin/sh", "-c", script)
	cmd.WaitDelay = time.Second
	u, err := user.Lookup(m.User)
	if err != nil {
		return fmt.Errorf("check: %v", err)
	}
	cmd.Env = []string{"HOME=" + u.HomeDir, "USER=" + u.Username, "LOGNAME=" + u.Username,
		"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"}
	cmd.Dir = u.HomeDir
	if m.Workdir != "" && m.Workdir != "~" {
		cmd.Dir = m.Workdir
	}
	if os.Geteuid() == 0 {
		uid, _ := strconv.ParseUint(u.Uid, 10, 32)
		gid, _ := strconv.ParseUint(u.Gid, 10, 32)
		var groups []uint32
		if gids, err := u.GroupIds(); err == nil {
			for _, g := range gids {
				if n, err := strconv.ParseUint(g, 10, 32); err == nil {
					groups = append(groups, uint32(n))
				}
			}
		}
		cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uint32(uid), Gid: uint32(gid), Groups: groups}}
	}
	out, err := cmd.CombinedOutput()
	if err == nil {
		return nil
	}
	msg := strings.TrimSpace(string(out))
	if i := strings.LastIndex(msg, "\n"); i >= 0 {
		msg = msg[i+1:]
	}
	if ctx.Err() != nil {
		return errors.New("check script timed out (10 s)")
	}
	if msg == "" {
		return fmt.Errorf("check script: %v", err)
	}
	return fmt.Errorf("check script: %v: %s", err, msg)
}

// ---- monitors ----

type monitor struct {
	mu     sync.Mutex
	health string
	since  time.Time
	lastEr string
	cancel context.CancelFunc
}

var monitors sync.Map // name -> *monitor

func (m *monitor) set(h, errText string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.health != h {
		m.health, m.since = h, time.Now()
	}
	m.lastEr = errText
}

func (m *monitor) get() (string, time.Time, string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.health, m.since, m.lastEr
}

func stopMonitor(name string) {
	if v, ok := monitors.LoadAndDelete(name); ok {
		v.(*monitor).cancel()
	}
}

// startMonitor (re)starts the readiness monitor for a running unit.
func startMonitor(name string, meta unitMeta) {
	stopMonitor(name)
	if meta.Ready == nil {
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	mon := &monitor{cancel: cancel}
	mon.set(proto.HealthStarting, "")
	monitors.Store(name, mon)
	c := meta.Ready
	interval := time.Duration(max(c.Interval, 1)) * time.Second
	timeout := time.Duration(c.Timeout) * time.Second
	if timeout == 0 {
		timeout = 120 * time.Second
	}
	go func() {
		defer cancel()
		started, lastPID, fails := time.Now(), 0, 0
		for {
			st, err := status(ctx, name)
			if ctx.Err() != nil {
				return
			}
			if err == nil {
				if st.State != "active" && st.State != "activating" && st.State != "reloading" {
					if st.State == "inactive" || st.State == "failed" {
						monitors.CompareAndDelete(name, mon)
						return // unit gone; nothing to monitor
					}
				}
				if st.PID != lastPID { // first run, or systemd restarted the process
					if lastPID != 0 {
						started, fails = time.Now(), 0
						mon.set(proto.HealthStarting, "process restarted")
					}
					lastPID = st.PID
				}
				if st.State == "active" && st.PID != 0 {
					cerr := probe(ctx, c, meta, false)
					if ctx.Err() != nil {
						return
					}
					h, _, _ := mon.get()
					switch {
					case cerr == nil:
						fails = 0
						mon.set(proto.HealthReady, "")
					case h == proto.HealthReady || h == proto.HealthUnhealthy:
						fails++
						if fails >= 3 {
							mon.set(proto.HealthUnhealthy, cerr.Error())
						} else {
							mon.set(h, cerr.Error())
						}
					case time.Since(started) > timeout:
						mon.set(proto.HealthTimeout, cerr.Error())
					default:
						mon.set(proto.HealthStarting, cerr.Error())
					}
				} else {
					h, _, _ := mon.get()
					if h == proto.HealthReady || h == proto.HealthUnhealthy {
						started = time.Now()
					}
					mon.set(proto.HealthStarting, "process not running yet")
				}
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(interval):
			}
		}
	}()
}

// applyHealth fills the health fields of st from the monitor (if any).
func applyHealth(name string, st *proto.Status) {
	if st == nil || (st.State != "active" && st.State != "activating" && st.State != "reloading") {
		return
	}
	if v, ok := monitors.Load(name); ok {
		h, since, e := v.(*monitor).get()
		st.Health, st.CheckError = h, e
		st.HealthSince = since.UTC().Format(time.RFC3339)
	}
}

// resumeMonitors restarts monitors for units that are still running after an
// agent restart, and forgets metadata of units that are gone.
func resumeMonitors() {
	ents, _ := os.ReadDir(runDir)
	for _, e := range ents {
		name, ok := strings.CutSuffix(e.Name(), ".json")
		if !ok || !proto.BaseRE.MatchString(name) {
			continue
		}
		st, err := status(context.Background(), name)
		if err != nil {
			continue
		}
		if st.State == "active" || st.State == "activating" || st.State == "reloading" {
			if m, ok := loadMeta(name); ok {
				startMonitor(name, m)
				log.Printf("resumed ready check for %s", unitOf(name))
			}
		} else {
			os.Remove(metaPath(name))
		}
	}
}

// waitStopped polls the stopped check until it passes or times out.
func waitStopped(ctx context.Context, name string, meta unitMeta) error {
	c := meta.Stopped
	if c == nil {
		return nil
	}
	timeout := time.Duration(c.Timeout) * time.Second
	if timeout == 0 {
		timeout = 30 * time.Second
	}
	interval := time.Duration(max(c.Interval, 1)) * time.Second
	if interval > time.Second {
		interval = time.Second
	}
	deadline := time.Now().Add(timeout)
	for {
		err := probe(ctx, c, meta, true)
		if err == nil {
			return nil
		}
		if time.Now().After(deadline) || ctx.Err() != nil {
			return fmt.Errorf("processes have exited, but the stopped check still fails after %s: %v", timeout, err)
		}
		time.Sleep(interval)
	}
}

// handleWait: GET /v1/units/{name}/wait?for=ready|stopped&timeout=SECONDS
// Blocks until the condition holds, the service fails, or the timeout.
func handleWait(w http.ResponseWriter, r *http.Request, name string) {
	what := r.URL.Query().Get("for")
	if what != "ready" && what != "stopped" {
		writeJSON(w, 400, proto.Result{Error: "for must be ready or stopped"})
		return
	}
	secs, _ := strconv.Atoi(r.URL.Query().Get("timeout"))
	if secs <= 0 || secs > 3600 {
		secs = 300
	}
	ctx, cancel := context.WithTimeout(r.Context(), time.Duration(secs)*time.Second)
	defer cancel()
	firstRestarts := -1
	for {
		st, err := status(ctx, name)
		if err == nil {
			applyHealth(name, st)
			if firstRestarts < 0 {
				firstRestarts = st.Restarts
			}
			running := st.State == "active" || st.State == "activating" || st.State == "reloading"
			if what == "stopped" && !running {
				meta, _ := loadMeta(name)
				if meta.Stopped == nil || probe(ctx, meta.Stopped, meta, true) == nil {
					writeJSON(w, 200, proto.Result{OK: true, Status: st})
					return
				}
			}
			if what == "ready" {
				switch {
				case !running:
					writeJSON(w, 200, proto.Result{Error: "service is not running (" + st.State + ")", Status: st})
					return
				case st.Restarts-firstRestarts >= 3:
					writeJSON(w, 200, proto.Result{Error: "service is crash-looping (restarted 3 times while waiting)", Status: st})
					return
				case st.Health == proto.HealthReady:
					writeJSON(w, 200, proto.Result{OK: true, Status: st})
					return
				case st.Health == "" && st.State == "active":
					writeJSON(w, 200, proto.Result{OK: true, Status: st}) // no ready check: running = ready
					return
				case st.Health == proto.HealthTimeout:
					writeJSON(w, 200, proto.Result{Error: "not ready within its timeout: " + st.CheckError, Status: st})
					return
				}
			}
		}
		select {
		case <-ctx.Done():
			st, _ := status(context.Background(), name)
			applyHealth(name, st)
			writeJSON(w, 200, proto.Result{Error: fmt.Sprintf("still not %s after %d s", what, secs), Status: st})
			return
		case <-time.After(250 * time.Millisecond):
		}
	}
}
