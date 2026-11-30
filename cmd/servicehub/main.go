// servicehub: the Service Hub controller. Holds the service definitions,
// serves the web UI + JSON API, and drives the agents over mutual TLS.
package main

import (
	"context"
	"crypto/ed25519"
	"crypto/subtle"
	"embed"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net"
	"net/http"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/haystack-meme/servicehub/internal/keys"
	"github.com/haystack-meme/servicehub/internal/proto"
)

//go:embed web
var webFS embed.FS

type Node struct {
	Addr   string `json:"addr"`
	Pubkey string `json:"pubkey"`
}

type Service struct {
	Node        string            `json:"node"`
	Description string            `json:"description,omitempty"`
	Cmd         string            `json:"cmd"`
	Workdir     string            `json:"workdir,omitempty"`
	User        string            `json:"user,omitempty"`
	Groups      string            `json:"groups,omitempty"`
	Env         map[string]string `json:"env,omitempty"`
	Properties  map[string]string `json:"properties,omitempty"`
}

// Defaults apply to every service unless the service sets its own value
// (env and properties are merged, service wins).
type Defaults struct {
	Workdir    string            `json:"workdir,omitempty"`
	User       string            `json:"user,omitempty"`
	Groups     string            `json:"groups,omitempty"`
	Env        map[string]string `json:"env,omitempty"`
	Properties map[string]string `json:"properties,omitempty"`
}

type Config struct {
	Defaults Defaults           `json:"defaults"`
	Nodes    map[string]Node    `json:"nodes"`
	Services map[string]Service `json:"services"`
}

type Hub struct {
	path    string
	cert    tlsCertificate
	pub     ed25519.PublicKey
	mu      sync.Mutex
	clients map[string]*http.Client // key: addr|pubkey
	opLocks sync.Map
}

func main() {
	keygen := flag.Bool("keygen", false, "generate a new hub keypair at --key and print the public key")
	pubkey := flag.Bool("pubkey", false, "print the public key of --key")
	serve := flag.Bool("serve", false, "run the hub (web UI + API)")
	port := flag.Int("port", 8700, "listen port (with --serve)")
	listen := flag.String("listen", "127.0.0.1", "listen address (with --serve)")
	keyPath := flag.String("key", "hub.key", "hub private key file")
	cfgPath := flag.String("config", "config.json", "config file (nodes + services)")
	version := flag.Bool("version", false, "print version")
	flag.Parse()

	switch {
	case *version:
		fmt.Println("servicehub", proto.Version)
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
		runHub(*listen, *port, *keyPath, *cfgPath)
	default:
		fmt.Fprintln(os.Stderr, "usage: servicehub --keygen | --pubkey | --serve [--port N] [--listen ADDR]  [--key FILE] [--config FILE]")
		flag.PrintDefaults()
		os.Exit(2)
	}
}

func runHub(addr string, port int, keyPath, cfgPath string) {
	priv, err := keys.Load(keyPath)
	if err != nil {
		log.Fatalf("load key: %v (run --keygen first)", err)
	}
	cert, err := keys.Cert(priv, "servicehub")
	if err != nil {
		log.Fatal(err)
	}
	h := &Hub{path: cfgPath, cert: cert, pub: priv.Public().(ed25519.PublicKey), clients: map[string]*http.Client{}}
	if _, err := h.load(); err != nil {
		log.Fatalf("config: %v", err)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/state", h.apiState)
	mux.HandleFunc("GET /api/hub", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, map[string]string{"version": proto.Version, "pubkey": keys.FormatPub(h.pub), "config": h.path})
	})
	mux.HandleFunc("POST /api/services/{name}/{action}", h.apiAction)
	mux.HandleFunc("GET /api/services/{name}/logs", h.apiLogs)
	mux.HandleFunc("PUT /api/services/{name}", h.apiPut)
	mux.HandleFunc("DELETE /api/services/{name}", h.apiDelete)
	sub, _ := fs.Sub(webFS, "web")
	mux.Handle("GET /", http.FileServerFS(sub))

	var handler http.Handler = mux
	if pw := os.Getenv("SERVICEHUB_PASSWORD"); pw != "" {
		handler = basicAuth(pw, mux)
	} else if addr != "127.0.0.1" && addr != "localhost" {
		log.Printf("WARNING: listening on %s without SERVICEHUB_PASSWORD", addr)
	}
	srv := &http.Server{Addr: net.JoinHostPort(addr, strconv.Itoa(port)), Handler: logReq(handler), ReadHeaderTimeout: 10 * time.Second}
	log.Printf("servicehub %s: http://%s  (config %s, hub key %s)", proto.Version, srv.Addr, cfgPath, keys.FormatPub(h.pub))
	log.Fatal(srv.ListenAndServe())
}

// ---- config ----

func (h *Hub) load() (*Config, error) {
	b, err := os.ReadFile(h.path)
	if errors.Is(err, os.ErrNotExist) {
		return &Config{Nodes: map[string]Node{}, Services: map[string]Service{}}, nil
	}
	if err != nil {
		return nil, err
	}
	var c Config
	if err := json.Unmarshal(b, &c); err != nil {
		return nil, fmt.Errorf("%s: %v", h.path, err)
	}
	if c.Nodes == nil {
		c.Nodes = map[string]Node{}
	}
	if c.Services == nil {
		c.Services = map[string]Service{}
	}
	return &c, nil
}

func (h *Hub) save(c *Config) error {
	b, _ := json.MarshalIndent(c, "", "  ")
	tmp := h.path + ".tmp"
	if err := os.WriteFile(tmp, append(b, '\n'), 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, h.path)
}

func (h *Hub) validate(c *Config, name string, s Service) error {
	if !proto.NameRE.MatchString(name) {
		return errors.New("name must be lowercase letters, digits and dashes")
	}
	if _, ok := c.Nodes[s.Node]; !ok {
		return fmt.Errorf("unknown node %q", s.Node)
	}
	if _, err := splitArgs(s.Cmd); err != nil {
		return err
	}
	if strings.TrimSpace(s.Cmd) == "" {
		return errors.New("command is empty")
	}
	return nil
}

// ---- agent client ----



func (h *Hub) client(n Node) (*http.Client, error) {
	pub, err := keys.ParsePub(n.Pubkey)
	if err != nil {
		return nil, fmt.Errorf("node pubkey: %v", err)
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	k := n.Addr + "|" + n.Pubkey
	if c := h.clients[k]; c != nil {
		return c, nil
	}
	c := &http.Client{Transport: &http.Transport{
		TLSClientConfig:     keys.ClientTLS(h.cert, pub),
		DialContext:         (&net.Dialer{Timeout: 3 * time.Second}).DialContext,
		TLSHandshakeTimeout: 5 * time.Second,
		IdleConnTimeout:     60 * time.Second,
	}}
	h.clients[k] = c
	return c, nil
}

// call does an agent request and decodes JSON into out (if non-nil); returns raw body too.
func (h *Hub) call(ctx context.Context, n Node, method, path string, body any, out any) ([]byte, int, error) {
	c, err := h.client(n)
	if err != nil {
		return nil, 0, err
	}
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = strings.NewReader(string(b))
	}
	req, _ := http.NewRequestWithContext(ctx, method, "https://"+n.Addr+path, rd)
	resp, err := c.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if err != nil {
		return nil, resp.StatusCode, err
	}
	if out != nil {
		if err := json.Unmarshal(b, out); err != nil {
			return b, resp.StatusCode, fmt.Errorf("bad agent response (%d): %s", resp.StatusCode, strings.TrimSpace(string(b)))
		}
	}
	return b, resp.StatusCode, nil
}

// ---- API ----

type nodeView struct {
	Name   string      `json:"name"`
	Addr   string      `json:"addr"`
	Online bool        `json:"online"`
	Error  string      `json:"error,omitempty"`
	Info   *proto.Info `json:"info,omitempty"`
}

type serviceView struct {
	Name string `json:"name"`
	Service
	Status *proto.Status `json:"status,omitempty"`
	Error  string        `json:"error,omitempty"`
}

func (h *Hub) apiState(w http.ResponseWriter, r *http.Request) {
	c, err := h.load()
	if err != nil {
		writeJSON(w, 500, errBody(err))
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 6*time.Second)
	defer cancel()
	var wg sync.WaitGroup
	nodes := make([]nodeView, 0, len(c.Nodes))
	for name, n := range c.Nodes {
		nodes = append(nodes, nodeView{Name: name, Addr: n.Addr})
	}
	sort.Slice(nodes, func(i, j int) bool { return nodes[i].Name < nodes[j].Name })
	online := map[string]bool{}
	for i := range nodes {
		wg.Add(1)
		go func(v *nodeView) {
			defer wg.Done()
			var info proto.Info
			if _, code, err := h.call(ctx, c.Nodes[v.Name], "GET", "/v1/info", nil, &info); err != nil {
				v.Error = shortErr(err)
			} else if code != 200 {
				v.Error = fmt.Sprintf("agent returned %d", code)
			} else {
				v.Online, v.Info = true, &info
			}
		}(&nodes[i])
	}
	wg.Wait()
	for _, n := range nodes {
		online[n.Name] = n.Online
	}
	svcs := make([]serviceView, 0, len(c.Services))
	for name, s := range c.Services {
		svcs = append(svcs, serviceView{Name: name, Service: s})
	}
	sort.Slice(svcs, func(i, j int) bool { return svcs[i].Name < svcs[j].Name })
	for i := range svcs {
		v := &svcs[i]
		if !online[v.Node] {
			v.Error = "node offline"
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			var st proto.Status
			if _, _, err := h.call(ctx, c.Nodes[v.Node], "GET", "/v1/units/"+v.Name, nil, &st); err != nil {
				v.Error = shortErr(err)
			} else {
				v.Status = &st
			}
		}()
	}
	wg.Wait()
	writeJSON(w, 200, map[string]any{"nodes": nodes, "services": svcs, "defaults": c.Defaults})
}

func (h *Hub) lookup(w http.ResponseWriter, name string) (*Config, Service, Node, bool) {
	c, err := h.load()
	if err != nil {
		writeJSON(w, 500, errBody(err))
		return nil, Service{}, Node{}, false
	}
	s, ok := c.Services[name]
	if !ok {
		writeJSON(w, 404, errBody(fmt.Errorf("no service %q", name)))
		return nil, s, Node{}, false
	}
	n, ok := c.Nodes[s.Node]
	if !ok {
		writeJSON(w, 500, errBody(fmt.Errorf("service %q refers to unknown node %q", name, s.Node)))
		return nil, s, n, false
	}
	return c, s, n, true
}

func (h *Hub) apiAction(w http.ResponseWriter, r *http.Request) {
	name, action := r.PathValue("name"), r.PathValue("action")
	if action != "start" && action != "stop" && action != "restart" {
		writeJSON(w, 404, errBody(errors.New("unknown action")))
		return
	}
	c, s, n, ok := h.lookup(w, name)
	if !ok {
		return
	}
	m, _ := h.opLocks.LoadOrStore(name, &sync.Mutex{})
	m.(*sync.Mutex).Lock()
	defer m.(*sync.Mutex).Unlock()

	ctx, cancel := context.WithTimeout(r.Context(), 90*time.Second)
	defer cancel()
	var res proto.Result
	do := func(act string) (int, error) {
		var body any
		if act == "start" {
			argv, _ := splitArgs(s.Cmd)
			body = proto.Spec{Cmd: argv, Workdir: def(s.Workdir, c.Defaults.Workdir), User: def(s.User, c.Defaults.User),
				Groups: def(s.Groups, c.Defaults.Groups), Env: merge(c.Defaults.Env, s.Env), Properties: merge(c.Defaults.Properties, s.Properties)}
		}
		res = proto.Result{}
		_, code, err := h.call(ctx, n, "POST", "/v1/units/"+name+"/"+act, body, &res)
		return code, err
	}
	var code int
	var err error
	if action == "restart" {
		if code, err = do("stop"); err == nil && res.OK {
			code, err = do("start")
		}
	} else {
		code, err = do(action)
	}
	if err != nil {
		writeJSON(w, 502, errBody(err))
		return
	}
	log.Printf("%s %s@%s: ok=%v %s", action, name, s.Node, res.OK, res.Error)
	writeJSON(w, code, res)
}

func (h *Hub) apiLogs(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	_, _, n, ok := h.lookup(w, name)
	if !ok {
		return
	}
	lines := r.URL.Query().Get("lines")
	if _, err := strconv.Atoi(lines); err != nil {
		lines = "200"
	}
	b, _, err := h.call(r.Context(), n, "GET", "/v1/units/"+name+"/logs?lines="+lines, nil, nil)
	if err != nil {
		http.Error(w, err.Error(), 502)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Write(b)
}

var cfgMu sync.Mutex

func (h *Hub) apiPut(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	var s Service
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&s); err != nil {
		writeJSON(w, 400, errBody(err))
		return
	}
	cfgMu.Lock()
	defer cfgMu.Unlock()
	c, err := h.load()
	if err != nil {
		writeJSON(w, 500, errBody(err))
		return
	}
	if err := h.validate(c, name, s); err != nil {
		writeJSON(w, 400, errBody(err))
		return
	}
	c.Services[name] = s
	if err := h.save(c); err != nil {
		writeJSON(w, 500, errBody(err))
		return
	}
	log.Printf("saved service %s", name)
	writeJSON(w, 200, map[string]bool{"ok": true})
}

func (h *Hub) apiDelete(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	cfgMu.Lock()
	defer cfgMu.Unlock()
	c, s, n, ok := h.lookup(w, name)
	if !ok {
		return
	}
	var st proto.Status
	if _, _, err := h.call(r.Context(), n, "GET", "/v1/units/"+name, nil, &st); err == nil && (st.State == "active" || st.State == "activating") {
		writeJSON(w, 409, errBody(fmt.Errorf("%s is running on %s; stop it first", name, s.Node)))
		return
	}
	delete(c.Services, name)
	if err := h.save(c); err != nil {
		writeJSON(w, 500, errBody(err))
		return
	}
	log.Printf("deleted service %s", name)
	writeJSON(w, 200, map[string]bool{"ok": true})
}

// ---- helpers ----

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

func merge(a, b map[string]string) map[string]string {
	if len(a) == 0 {
		return b
	}
	m := map[string]string{}
	for k, v := range a {
		m[k] = v
	}
	for k, v := range b {
		m[k] = v
	}
	return m
}

func errBody(err error) map[string]any { return map[string]any{"ok": false, "error": err.Error()} }

func shortErr(err error) string {
	s := err.Error()
	switch {
	case strings.Contains(s, "connection refused"):
		return "agent not running (connection refused)"
	case strings.Contains(s, "pinned key"):
		return "agent key mismatch"
	case strings.Contains(s, "timeout"), strings.Contains(s, "deadline"):
		return "unreachable (timeout)"
	case strings.Contains(s, "certificate"), strings.Contains(s, "tls"):
		return "TLS rejected (agent does not trust this hub key?)"
	}
	return s
}

func basicAuth(pw string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, p, ok := r.BasicAuth()
		if !ok || subtle.ConstantTimeCompare([]byte(p), []byte(pw)) != 1 {
			w.Header().Set("WWW-Authenticate", `Basic realm="Service Hub"`)
			http.Error(w, "unauthorized", 401)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func logReq(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" {
			log.Printf("%s %s from %s", r.Method, r.URL.Path, r.RemoteAddr)
		}
		next.ServeHTTP(w, r)
	})
}

