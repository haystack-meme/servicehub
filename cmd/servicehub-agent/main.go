// servicehub-agent: the per-node connector of Service Hub. It accepts
// commands only from the hub (mutual TLS, pinned hub key) and runs
// transient <prefix><name>.service units with systemd-run.
package main

import (
	"bufio"
	"crypto/ed25519"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/haystack-meme/servicehub/internal/keys"
	"github.com/haystack-meme/servicehub/internal/proto"
)

func main() {
	keygen := flag.Bool("keygen", false, "generate a new keypair at --key and print the public key")
	pubkey := flag.Bool("pubkey", false, "print the public key of --key")
	serve := flag.Bool("serve", false, "run the agent server")
	port := flag.Int("port", 8701, "listen port (with --serve)")
	listen := flag.String("listen", "0.0.0.0", "listen address (with --serve)")
	keyPath := flag.String("key", "/etc/servicehub/agent.key", "private key file")
	hubPub := flag.String("hub-pubkey", "", "hub public key (shk1:... or @file); only this hub may connect")
	prefix := flag.String("unit-prefix", proto.DefaultPrefix, "unit prefix used when the hub doesn't send one (the hub's setting normally decides)")
	version := flag.Bool("version", false, "print version")
	flag.Parse()

	switch {
	case *version:
		fmt.Println("servicehub-agent", proto.Version)
	case *keygen:
		pub, err := keys.Generate(*keyPath)
		if err != nil {
			log.Fatalf("keygen: %v", err)
		}
		fmt.Fprintf(os.Stderr, "wrote %s\n", *keyPath)
		fmt.Println(keys.FormatPub(pub))
	case *pubkey:
		k, err := keys.Load(*keyPath)
		if err != nil {
			log.Fatal(err)
		}
		fmt.Println(keys.FormatPub(k.Public().(ed25519.PublicKey)))
	case *serve:
		if !proto.PrefixRE.MatchString(*prefix) {
			log.Fatal("--unit-prefix must be lowercase letters/digits/dashes and end with \"-\"")
		}
		unitPrefix = *prefix
		runServer(*listen, *port, *keyPath, *hubPub)
	default:
		fmt.Fprintln(os.Stderr, "usage: servicehub-agent --keygen | --pubkey | --serve --port N --hub-pubkey KEY  [--key FILE]")
		flag.PrintDefaults()
		os.Exit(2)
	}
}

// unitPrefix is the fallback; normally each request carries ?prefix= (the
// hub's unit prefix setting). Handlers work with the "base" = prefix+name.
var unitPrefix = proto.DefaultPrefix

func unitOf(base string) string { return base + ".service" }

// reqPrefix returns the prefix sent by the hub, or the fallback.
func reqPrefix(r *http.Request) (string, bool) {
	p := r.URL.Query().Get("prefix")
	if p == "" {
		return unitPrefix, true
	}
	return p, proto.PrefixRE.MatchString(p)
}

func runServer(addr string, port int, keyPath, hubPub string) {
	priv, err := keys.Load(keyPath)
	if err != nil {
		log.Fatalf("load key: %v (run --keygen first)", err)
	}
	if hubPub == "" {
		log.Fatal("--hub-pubkey is required")
	}
	hub, err := keys.ParsePub(hubPub)
	if err != nil {
		log.Fatalf("--hub-pubkey: %v", err)
	}
	host, _ := os.Hostname()
	cert, err := keys.Cert(priv, host)
	if err != nil {
		log.Fatal(err)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/info", handleInfo)
	mux.HandleFunc("GET /v1/units/{name}", withName(func(w http.ResponseWriter, r *http.Request, n string) {
		st, err := status(r.Context(), n)
		if err != nil {
			writeJSON(w, 500, proto.Result{Error: err.Error()})
			return
		}
		applyHealth(n, st)
		writeJSON(w, 200, st)
	}))
	mux.HandleFunc("POST /v1/units/{name}/start", withName(handleStart))
	mux.HandleFunc("POST /v1/units/{name}/stop", withName(handleStop))
	mux.HandleFunc("GET /v1/units/{name}/logs", withName(handleLogs))
	mux.HandleFunc("GET /v1/units/{name}/wait", withName(handleWait))
	resumeMonitors()

	srv := &http.Server{
		Addr:              net.JoinHostPort(addr, strconv.Itoa(port)),
		Handler:           mux,
		TLSConfig:         keys.ServerTLS(cert, hub),
		ReadHeaderTimeout: 10 * time.Second,
		ErrorLog:          log.New(os.Stderr, "http: ", 0),
	}
	log.Printf("servicehub-agent %s on %s (units %s*, key %s, root=%v)", proto.Version, srv.Addr, unitPrefix, keys.FormatPub(priv.Public().(ed25519.PublicKey)), os.Geteuid() == 0)
	log.Fatal(srv.ListenAndServeTLS("", ""))
}

// ---- systemd ----

// run executes a privileged command; uses sudo -n when not root.
func run(ctx context.Context, argv ...string) (string, string, error) {
	if os.Geteuid() != 0 && (argv[0] == "systemd-run" || argv[0] == "systemctl" && argv[1] != "show") {
		argv = append([]string{"sudo", "-n"}, argv...)
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Minute) // stop may take TimeoutStopSec
	defer cancel()
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	var out, errb strings.Builder
	cmd.Stdout, cmd.Stderr = &out, &errb
	err := cmd.Run()
	return out.String(), strings.TrimSpace(errb.String()), err
}

func status(ctx context.Context, name string) (*proto.Status, error) {
	unit := unitOf(name)
	out, serr, err := run(ctx, "systemctl", "show", unit, "--no-pager",
		"-p", "ActiveState,SubState,MainPID,ActiveEnterTimestamp,NRestarts,Result,FragmentPath,Transient,MemoryCurrent")
	if err != nil {
		return nil, fmt.Errorf("systemctl show: %v: %s", err, serr)
	}
	p := map[string]string{}
	for _, l := range strings.Split(out, "\n") {
		if k, v, ok := strings.Cut(l, "="); ok {
			p[k] = v
		}
	}
	st := &proto.Status{Unit: unit, State: p["ActiveState"], Sub: p["SubState"], Result: p["Result"],
		Since: p["ActiveEnterTimestamp"], Transient: p["Transient"] == "yes", UnitFile: p["FragmentPath"]}
	st.PID, _ = strconv.Atoi(p["MainPID"])
	st.Restarts, _ = strconv.Atoi(p["NRestarts"])
	if m, err := strconv.ParseUint(p["MemoryCurrent"], 10, 64); err == nil {
		st.MemBytes = m
	}
	if st.State == "inactive" {
		st.Since = ""
	}
	return st, nil
}

var locks sync.Map // per-unit mutex

func lock(name string) func() {
	m, _ := locks.LoadOrStore(name, &sync.Mutex{})
	mu := m.(*sync.Mutex)
	mu.Lock()
	return mu.Unlock
}

func handleStart(w http.ResponseWriter, r *http.Request, name string) {
	var spec proto.Spec
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&spec); err != nil || len(spec.Cmd) == 0 {
		writeJSON(w, 400, proto.Result{Error: "body must be a spec with non-empty cmd"})
		return
	}
	for _, c := range []*proto.Check{spec.Ready, spec.Stopped} {
		if c != nil {
			if err := c.Validate(); err != nil {
				writeJSON(w, 400, proto.Result{Error: err.Error()})
				return
			}
		}
	}
	defer lock(name)()
	ctx := r.Context()
	st, err := status(ctx, name)
	if err != nil {
		writeJSON(w, 500, proto.Result{Error: err.Error()})
		return
	}
	if st.State == "active" || st.State == "activating" || st.State == "reloading" {
		applyHealth(name, st)
		writeJSON(w, 200, proto.Result{OK: true, Already: true, Status: st})
		return
	}
	if st.UnitFile != "" && !st.Transient {
		writeJSON(w, 409, proto.Result{Error: st.UnitFile + " exists on this node; Service Hub only manages transient units", Status: st})
		return
	}
	run(ctx, "systemctl", "reset-failed", unitOf(name))

	if spec.User == "" {
		writeJSON(w, 400, proto.Result{Error: "no user set for this service (set \"user\" in the service or in the hub's \"defaults\")"})
		return
	}
	user := spec.User
	props := map[string]string{
		"WorkingDirectory":    def(spec.Workdir, "~"),
		"Restart":             "on-failure",
		"RestartSec":          "5",
		"TimeoutStopSec":      "30",
		"After":               "network-online.target",
	}
	if spec.Groups != "" {
		props["SupplementaryGroups"] = spec.Groups
	}
	for k, v := range spec.Properties {
		props[k] = v
	}
	argv := []string{"systemd-run", "--unit=" + unitOf(name), "--description=" + name + " (servicehub)",
		"--uid=" + user, "--gid=" + user, "--collect"}
	for k, v := range props {
		argv = append(argv, "-p", k+"="+v)
	}
	for k, v := range spec.Env {
		argv = append(argv, "--setenv="+k+"="+v)
	}
	argv = append(argv, "--")
	argv = append(argv, spec.Cmd...)
	meta := unitMeta{Ready: spec.Ready, Stopped: spec.Stopped, User: user, Workdir: spec.Workdir}
	if err := saveMeta(name, meta); err != nil {
		writeJSON(w, 500, proto.Result{Error: "saving check settings: " + err.Error()})
		return
	}
	if _, serr, err := run(ctx, argv...); err != nil {
		os.Remove(metaPath(name))
		writeJSON(w, 502, proto.Result{Error: fmt.Sprintf("systemd-run: %v: %s", err, serr)})
		return
	}
	startMonitor(name, meta)
	log.Printf("started %s: %q", unitOf(name), spec.Cmd)
	// systemd-run succeeds as soon as the unit is queued; catch services that
	// die right away (bad user, missing binary, crash on startup).
	for i := 0; i < 5; i++ {
		time.Sleep(250 * time.Millisecond)
		st, _ = status(ctx, name)
		if st != nil && (st.State == "failed" || st.Sub == "auto-restart" || st.State == "inactive") {
			out, _, _ := run(ctx, "journalctl", "-u", unitOf(name), "-n", "5", "--no-pager", "-o", "cat")
			msg := fmt.Sprintf("%s exited right after starting (%s)", unitOf(name), st.Result)
			if t := strings.TrimSpace(out); t != "" {
				msg += ":\n" + t
			}
			writeJSON(w, 200, proto.Result{Error: msg, Status: st})
			return
		}
	}
	applyHealth(name, st)
	writeJSON(w, 200, proto.Result{OK: true, Status: st})
}

func handleStop(w http.ResponseWriter, r *http.Request, name string) {
	defer lock(name)()
	ctx := r.Context()
	st, err := status(ctx, name)
	if err == nil && st.UnitFile != "" && !st.Transient {
		writeJSON(w, 409, proto.Result{Error: st.UnitFile + " is a real unit file; not managed by Service Hub", Status: st})
		return
	}
	meta, _ := loadMeta(name)
	stopMonitor(name)
	// systemctl stop returns only after every process in the unit's cgroup
	// has exited (SIGKILL after TimeoutStopSec).
	if _, serr, err := run(ctx, "systemctl", "stop", unitOf(name)); err != nil && !strings.Contains(serr, "not loaded") {
		writeJSON(w, 502, proto.Result{Error: fmt.Sprintf("systemctl stop: %v: %s", err, serr)})
		return
	}
	run(ctx, "systemctl", "reset-failed", unitOf(name))
	log.Printf("stopped %s", unitOf(name))
	if err := waitStopped(ctx, name, meta); err != nil {
		st, _ = status(ctx, name)
		writeJSON(w, 200, proto.Result{Error: err.Error(), Status: st})
		return
	}
	os.Remove(metaPath(name))
	st, _ = status(ctx, name)
	writeJSON(w, 200, proto.Result{OK: true, Status: st})
}

func handleLogs(w http.ResponseWriter, r *http.Request, name string) {
	n, _ := strconv.Atoi(r.URL.Query().Get("lines"))
	n = min(max(n, 1), 5000)
	if r.URL.Query().Get("lines") == "" {
		n = 200
	}
	out, serr, err := run(r.Context(), "journalctl", "-u", unitOf(name), "-n", strconv.Itoa(n), "--no-pager", "-o", "short-iso")
	if err != nil {
		out = "(journalctl failed: " + serr + ")\n"
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Write([]byte(out))
}

func handleInfo(w http.ResponseWriter, r *http.Request) {
	prefix, ok := reqPrefix(r)
	if !ok {
		writeJSON(w, 400, proto.Result{Error: "invalid prefix"})
		return
	}
	info := proto.Info{Prefix: prefix, Version: proto.Version, CPUs: runtime.NumCPU(), Running: []string{}, BootID: bootID()}
	info.Hostname, _ = os.Hostname()
	if b, err := os.ReadFile("/proc/uptime"); err == nil {
		fmt.Sscan(string(b), &info.UptimeSec)
	}
	if b, err := os.ReadFile("/proc/loadavg"); err == nil {
		fmt.Sscan(string(b), &info.Load[0], &info.Load[1], &info.Load[2])
	}
	if f, err := os.Open("/proc/meminfo"); err == nil {
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			var k string
			var v uint64
			fmt.Sscan(sc.Text(), &k, &v)
			switch k {
			case "MemTotal:":
				info.MemTotal = v * 1024
			case "MemAvailable:":
				info.MemAvail = v * 1024
			}
		}
		f.Close()
	}
	out, _, _ := run(r.Context(), "systemctl", "list-units", "--plain", "--no-legend", "--state=active,activating", prefix+"*")
	var units []string
	for _, f := range strings.Split(out, "\n") {
		if fs := strings.Fields(f); len(fs) > 0 {
			units = append(units, fs[0])
		}
	}
	// only transient units are Service Hub's (the prefix may also match real
	// units, e.g. the agent's own haystack-servicehub-agent.service)
	if len(units) > 0 {
		out, _, _ := run(r.Context(), append([]string{"systemctl", "show", "-p", "Id,Transient"}, units...)...)
		var id string
		for _, l := range strings.Split(out, "\n") {
			if v, ok := strings.CutPrefix(l, "Id="); ok {
				id = v
			} else if l == "Transient=yes" && id != "" {
				info.Running = append(info.Running, id)
			}
		}
	}
	writeJSON(w, 200, info)
}

// ---- helpers ----

func withName(h func(http.ResponseWriter, *http.Request, string)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		n := r.PathValue("name")
		prefix, ok := reqPrefix(r)
		if !proto.NameRE.MatchString(n) || !ok {
			writeJSON(w, 400, proto.Result{Error: "invalid service name or prefix"})
			return
		}
		h(w, r, prefix+n) // everything below works on the unit base name
	}
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(v)
}

func def(s, d string) string {
	if s == "" {
		return d
	}
	return s
}

// bootID changes on every boot: the kernel's boot id plus the start time of
// PID 1 (so a restarted container, which shares the host kernel, counts too).
func bootID() string {
	id, _ := os.ReadFile("/proc/sys/kernel/random/boot_id")
	st, _ := os.ReadFile("/proc/1/stat")
	f := strings.Fields(string(st))
	start := ""
	if len(f) > 21 {
		start = f[21]
	}
	return strings.TrimSpace(string(id)) + "/" + start
}
