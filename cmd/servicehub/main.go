// servicehub: the Service Hub controller. Holds the service definitions,
// serves the web UI + JSON API, and drives the agents over mutual TLS.
package main

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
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
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/haystack-meme/servicehub/internal/keys"
	"github.com/haystack-meme/servicehub/internal/proto"
)

//go:embed web
var webFS embed.FS

type Node struct {
	Addr   string   `json:"addr"`
	Pubkey string   `json:"pubkey"`
	GPUs   []string `json:"gpus,omitempty"` // names of the node's GPUs, for services to claim
}

type Service struct {
	Node        string            `json:"node"`
	Description string            `json:"description,omitempty"`
	URL         string            `json:"url,omitempty"` // web UI of the service; ":port[/path]" = on its node
	Cmd         string            `json:"cmd"`
	Workdir     string            `json:"workdir,omitempty"`
	User        string            `json:"user,omitempty"`
	Groups      string            `json:"groups,omitempty"`
	Env         map[string]string `json:"env,omitempty"`
	Properties  map[string]string `json:"properties,omitempty"`
	Ready       *CheckDef         `json:"ready,omitempty"`     // fully started when this passes
	Stopped     *CheckDef         `json:"stopped,omitempty"`   // fully stopped when this passes
	Slot        int               `json:"slot,omitempty"`      // port slot on its node: {{port}} / {{publicPort}}
	Vars        map[string]string `json:"vars,omitempty"`      // extra template variables
	Autostart   bool              `json:"autostart,omitempty"` // start it whenever its node has booted
	GPUs        []string          `json:"gpus,omitempty"`      // GPUs of its node it uses; services sharing one never run together
}

func checkSecs(c *CheckDef, def int) int {
	if c == nil {
		return 0
	}
	if c.Timeout > 0 {
		return c.Timeout
	}
	return def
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

// Settings are hub-wide options, editable in the UI.
type Settings struct {
	UnitPrefix string `json:"unitPrefix,omitempty"` // services run as <prefix><name>.service; default svchub-
	Slots      *Slots `json:"slots,omitempty"`      // port slots per node (default 20: 9001-9020 -> 127.0.0.1:19001-19020)
	// AutostartGPU allows "start at boot" for services that use a GPU (off by default).
	AutostartGPU bool `json:"autostartGPU,omitempty"`
}

func (s Settings) Prefix() string {
	if s.UnitPrefix == "" {
		return proto.DefaultPrefix
	}
	return s.UnitPrefix
}

type Config struct {
	Settings Settings           `json:"settings"`
	Defaults Defaults           `json:"defaults"`
	Nodes    map[string]Node    `json:"nodes"`
	Services map[string]Service `json:"services"`
	Links    map[string]Link    `json:"links,omitempty"` // other web interfaces shown on the home page
}

type Hub struct {
	path    string
	cert    tlsCertificate
	pub     ed25519.PublicKey
	mu      sync.Mutex
	clients map[string]*http.Client // key: addr|pubkey
	prefix  atomic.Value            // current unit prefix (string), refreshed on every config load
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
	authPath := flag.String("auth", "", "password file (default: auth.json next to --config)")
	useTLS := flag.Bool("tls", false, "serve HTTPS (self-signed certificate unless --tls-cert/--tls-key)")
	tlsCert := flag.String("tls-cert", "", "certificate file (PEM, with chain) for --tls")
	tlsKey := flag.String("tls-key", "", "private key file (PEM) for --tls")
	trustProxy := flag.Bool("trust-proxy", false, "behind a reverse proxy on this host: take the client address and scheme from X-Forwarded-For/-Proto of local connections")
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
		if *authPath == "" {
			*authPath = filepath.Join(filepath.Dir(*cfgPath), "auth.json")
		}
		runHub(*listen, *port, *keyPath, *cfgPath, *authPath, tlsOpts{*useTLS || *tlsCert != "", *tlsCert, *tlsKey}, *trustProxy)
	default:
		fmt.Fprintln(os.Stderr, "usage: servicehub --keygen | --pubkey | --serve [--port N] [--listen ADDR]  [--key FILE] [--config FILE]")
		flag.PrintDefaults()
		os.Exit(2)
	}
}

type tlsOpts struct {
	on        bool
	cert, key string
}

func runHub(addr string, port int, keyPath, cfgPath, authPath string, to tlsOpts, trustProxy bool) {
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
	go newAutostarter(h).run()

	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/state", h.apiState)
	mux.HandleFunc("GET /api/hub", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, map[string]string{"version": proto.Version, "pubkey": keys.FormatPub(h.pub), "config": h.path})
	})
	mux.HandleFunc("POST /api/services/{name}/{action}", h.apiAction)
	mux.HandleFunc("GET /api/services/{name}/logs", h.apiLogs)
	mux.HandleFunc("GET /api/services/{name}/wait", h.apiWait)
	mux.HandleFunc("GET /api/settings", h.apiGetSettings)
	mux.HandleFunc("PUT /api/settings", h.apiPutSettings)
	mux.HandleFunc("PUT /api/services/{name}", h.apiPut)
	mux.HandleFunc("PUT /api/nodes/{name}/gpus", h.apiNodeGPUs)
	mux.HandleFunc("PUT /api/links/{name}", h.apiPutLink)
	mux.HandleFunc("DELETE /api/links/{name}", h.apiDeleteLink)
	mux.HandleFunc("DELETE /api/services/{name}", h.apiDelete)
	sub, _ := fs.Sub(webFS, "web")
	mux.Handle("GET /", http.FileServerFS(sub))

	auth, err := loadAuth(authPath)
	if err != nil {
		log.Fatalf("auth: %v", err)
	}
	auth.register(mux)
	if !auth.isSet() {
		log.Printf("no password set yet: the web UI is open until one is set there")
	}
	var handler http.Handler = logReq(auth.middleware(mux))
	if trustProxy {
		handler = fromProxy(handler)
	}
	srv := &http.Server{Addr: net.JoinHostPort(addr, strconv.Itoa(port)), Handler: handler, ReadHeaderTimeout: 10 * time.Second}
	if !to.on {
		log.Printf("servicehub %s: http://%s  (config %s, hub key %s)", proto.Version, srv.Addr, cfgPath, keys.FormatPub(h.pub))
		log.Fatal(srv.ListenAndServe())
	}
	var webCert tls.Certificate
	if to.cert != "" {
		if to.key == "" {
			log.Fatal("--tls-cert needs --tls-key")
		}
		webCert, err = tls.LoadX509KeyPair(to.cert, to.key)
	} else {
		dir := filepath.Dir(cfgPath)
		webCert, err = selfSigned(filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key"))
	}
	if err != nil {
		log.Fatalf("tls: %v", err)
	}
	srv.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{webCert}}
	ln, err := net.Listen("tcp", srv.Addr)
	if err != nil {
		log.Fatal(err)
	}
	log.Printf("servicehub %s: https://%s  (config %s, hub key %s)", proto.Version, srv.Addr, cfgPath, keys.FormatPub(h.pub))
	log.Printf("tls certificate SHA-256 fingerprint: %s", fingerprint(webCert))
	log.Fatal(serveTLSWithRedirect(ln, srv))
}

// ---- config ----

func (h *Hub) load() (*Config, error) {
	b, err := os.ReadFile(h.path)
	if errors.Is(err, os.ErrNotExist) {
		h.prefix.Store(proto.DefaultPrefix)
		return &Config{Nodes: map[string]Node{}, Services: map[string]Service{}, Links: map[string]Link{}}, nil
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
	if c.Links == nil {
		c.Links = map[string]Link{}
	}
	h.prefix.Store(c.Settings.Prefix())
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
	if strings.TrimSpace(s.Cmd) == "" {
		return errors.New("command is empty")
	}
	if err := validateVars(s.Vars); err != nil {
		return err
	}
	if err := c.checkSlot(s.Node, s.Slot, name); err != nil {
		return err
	}
	if _, err := c.resolve(name, s); err != nil { // every template must expand
		return err
	}
	if err := c.autostartAllowed(s); err != nil {
		return err
	}
	have := map[string]bool{}
	for _, g := range c.Nodes[s.Node].GPUs {
		have[g] = true
	}
	seen := map[string]bool{}
	for _, g := range s.GPUs {
		if !have[g] {
			return fmt.Errorf("node %s has no GPU %q", s.Node, g)
		}
		if seen[g] {
			return fmt.Errorf("GPU %q listed twice", g)
		}
		seen[g] = true
	}
	return nil
}

// gpuConflicts lists the other services on the same node that share a GPU with
// name (sorted), and which GPUs they share.
func gpuConflicts(c *Config, name string) []gpuConflict {
	s := c.Services[name]
	mine := map[string]bool{}
	for _, g := range s.GPUs {
		mine[g] = true
	}
	var out []gpuConflict
	for other, o := range c.Services {
		if other == name || o.Node != s.Node {
			continue
		}
		var shared []string
		for _, g := range o.GPUs {
			if mine[g] {
				shared = append(shared, g)
			}
		}
		if len(shared) > 0 {
			out = append(out, gpuConflict{other, shared})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

type gpuConflict struct {
	Name string
	GPUs []string
}

func isRunning(st proto.Status) bool {
	switch st.State {
	case "active", "activating", "reloading", "deactivating":
		return true
	}
	return false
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
	// every agent request carries the hub's unit prefix
	if p, _ := h.prefix.Load().(string); p != "" {
		sep := "?"
		if strings.Contains(path, "?") {
			sep = "&"
		}
		path += sep + "prefix=" + url.QueryEscape(p)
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
	GPUs   []string    `json:"gpus"`
	Online bool        `json:"online"`
	Error  string      `json:"error,omitempty"`
	Info   *proto.Info `json:"info,omitempty"`
}

// serviceLink resolves a service's url; ":port[/path]" means on its node.
func serviceLink(u, nodeAddr string) (string, error) {
	if strings.HasPrefix(u, ":") {
		port, path, _ := strings.Cut(u[1:], "/")
		if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
			return "", fmt.Errorf("url %q: bad port", u)
		}
		host, _, err := net.SplitHostPort(nodeAddr)
		if err != nil {
			host = nodeAddr
		}
		return "http://" + net.JoinHostPort(host, port) + "/" + path, nil
	}
	if !strings.HasPrefix(u, "http://") && !strings.HasPrefix(u, "https://") {
		return "", fmt.Errorf("url must start with http://, https:// or :port")
	}
	return u, nil
}

type serviceView struct {
	Name string `json:"name"`
	Service
	PublicPort int           `json:"publicPort,omitempty"`
	Link       string        `json:"link,omitempty"` // resolved URL
	Status     *proto.Status `json:"status,omitempty"`
	Error      string        `json:"error,omitempty"`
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
		nodes = append(nodes, nodeView{Name: name, Addr: n.Addr, GPUs: append([]string{}, n.GPUs...)})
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
		v := serviceView{Name: name, Service: s}
		if s.Slot > 0 {
			v.PublicPort = c.Settings.Slots.withDefaults().PublicBase + s.Slot
		}
		if r, err := c.resolve(name, s); err == nil {
			v.Link = r.Link
		}
		svcs = append(svcs, v)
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
	if isPublic(r) {
		writeJSON(w, 200, map[string]any{"public": true, "nodes": nodes, "services": publicView(svcs), "links": c.linkViews()})
		return
	}
	writeJSON(w, 200, map[string]any{"nodes": nodes, "services": svcs, "links": c.linkViews(), "defaults": c.Defaults,
		"unitPrefix": c.Settings.Prefix(), "slots": c.Settings.Slots.withDefaults()})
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
	// Starting a GPU service stops the services that share its GPUs first.
	// Lock order: the node's GPU lock, then this service, then the others,
	// so two such starts on one node can't deadlock or both win.
	var conflicts []gpuConflict
	if action != "stop" && len(s.GPUs) > 0 {
		g, _ := h.opLocks.LoadOrStore("gpu@"+s.Node, &sync.Mutex{})
		g.(*sync.Mutex).Lock()
		defer g.(*sync.Mutex).Unlock()
		if c, err := h.load(); err == nil { // re-read: the config may have changed while waiting
			if _, ok := c.Services[name]; ok {
				conflicts = gpuConflicts(c, name)
			}
		}
	}
	m, _ := h.opLocks.LoadOrStore(name, &sync.Mutex{})
	m.(*sync.Mutex).Lock()
	defer m.(*sync.Mutex).Unlock()

	// ?wait=1: start/restart return only once the service is ready.
	wait := r.URL.Query().Get("wait") == "1" || r.URL.Query().Get("wait") == "true"
	readySecs := checkSecs(s.Ready, 120)
	budget := 16*time.Minute + time.Duration(checkSecs(s.Stopped, 30))*time.Second
	if wait {
		budget += time.Duration(readySecs+30) * time.Second
	}
	for _, o := range conflicts {
		budget += 16*time.Minute + time.Duration(checkSecs(c.Services[o.Name].Stopped, 30))*time.Second
	}
	ctx, cancel := context.WithTimeout(r.Context(), budget)
	defer cancel()

	var stopped []string
	if len(conflicts) > 0 {
		var cur proto.Status
		_, _, err := h.call(ctx, n, "GET", "/v1/units/"+name, nil, &cur)
		if err != nil {
			writeJSON(w, 502, errBody(err))
			return
		}
		if action == "restart" || !isRunning(cur) { // an already-running start changes nothing
			for _, o := range conflicts {
				ok, err := h.stopConflict(ctx, n, o.Name)
				if err != nil {
					log.Printf("%s %s@%s: could not stop %s (shares %s): %v", action, name, s.Node, o.Name, strings.Join(o.GPUs, ", "), err)
					writeJSON(w, 502, map[string]any{"ok": false, "stopped": stopped,
						"error": fmt.Sprintf("could not stop %s, which shares %s: %v", o.Name, strings.Join(o.GPUs, ", "), err)})
					return
				}
				if ok {
					log.Printf("%s %s@%s: stopped %s first (shares %s)", action, name, s.Node, o.Name, strings.Join(o.GPUs, ", "))
					stopped = append(stopped, o.Name)
				}
			}
		}
	}
	rs, err := c.resolve(name, s)
	if err != nil {
		writeJSON(w, 400, errBody(err))
		return
	}
	var res proto.Result
	do := func(act string) (int, error) {
		var body any
		if act == "start" {
			body = proto.Spec{Cmd: rs.Argv, Workdir: rs.Workdir, User: def(s.User, c.Defaults.User),
				Groups: def(s.Groups, c.Defaults.Groups), Env: rs.Env, Properties: rs.Properties,
				Ready: rs.Ready, Stopped: rs.Stopped}
		}
		res = proto.Result{}
		_, code, err := h.call(ctx, n, "POST", "/v1/units/"+name+"/"+act, body, &res)
		return code, err
	}
	var code int
	if action == "restart" {
		if code, err = do("stop"); err == nil && res.OK {
			code, err = do("start")
		}
	} else {
		code, err = do(action)
	}
	if err == nil && wait && res.OK && action != "stop" {
		res = proto.Result{}
		_, code, err = h.call(ctx, n, "GET", fmt.Sprintf("/v1/units/%s/wait?for=ready&timeout=%d", name, readySecs+15), nil, &res)
	}
	if err != nil {
		writeJSON(w, 502, errBody(err))
		return
	}
	log.Printf("%s %s@%s: ok=%v %s", action, name, s.Node, res.OK, res.Error)
	res.Stopped = stopped
	writeJSON(w, code, res)
}

// stopConflict stops another service if it is running; reports whether it did.
func (h *Hub) stopConflict(ctx context.Context, n Node, other string) (bool, error) {
	m, _ := h.opLocks.LoadOrStore(other, &sync.Mutex{})
	m.(*sync.Mutex).Lock()
	defer m.(*sync.Mutex).Unlock()
	var st proto.Status
	if _, _, err := h.call(ctx, n, "GET", "/v1/units/"+other, nil, &st); err != nil {
		return false, err
	}
	if !isRunning(st) {
		return false, nil
	}
	var res proto.Result
	_, code, err := h.call(ctx, n, "POST", "/v1/units/"+other+"/stop", nil, &res)
	if err != nil {
		return false, err
	}
	if !res.OK {
		if res.Error == "" {
			res.Error = fmt.Sprintf("agent returned %d", code)
		}
		return false, errors.New(res.Error)
	}
	return true, nil
}

// startService starts a service on its node without waiting for it to be
// ready (used by autostart; the API's start does more: GPU conflicts, wait).
func (h *Hub) startService(ctx context.Context, c *Config, name string, s Service) (proto.Result, error) {
	var res proto.Result
	n, ok := c.Nodes[s.Node]
	if !ok {
		return res, fmt.Errorf("unknown node %q", s.Node)
	}
	rs, err := c.resolve(name, s)
	if err != nil {
		return res, err
	}
	m, _ := h.opLocks.LoadOrStore(name, &sync.Mutex{})
	m.(*sync.Mutex).Lock()
	defer m.(*sync.Mutex).Unlock()
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	spec := proto.Spec{Cmd: rs.Argv, Workdir: rs.Workdir, User: def(s.User, c.Defaults.User), Groups: def(s.Groups, c.Defaults.Groups),
		Env: rs.Env, Properties: rs.Properties, Ready: rs.Ready, Stopped: rs.Stopped}
	_, _, err = h.call(ctx, n, "POST", "/v1/units/"+name+"/start", spec, &res)
	return res, err
}

// apiNodeGPUs: PUT /api/nodes/{name}/gpus {"gpus":["RTX 4090",…]} names a node's GPUs.
func (h *Hub) apiNodeGPUs(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	var body struct {
		GPUs []string `json:"gpus"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&body); err != nil {
		writeJSON(w, 400, errBody(err))
		return
	}
	gpus := []string{}
	seen := map[string]bool{}
	for _, g := range body.GPUs {
		g = strings.TrimSpace(g)
		if g == "" {
			continue
		}
		if len(g) > 64 || strings.ContainsAny(g, "\n\r\t") {
			writeJSON(w, 400, errBody(fmt.Errorf("GPU name %q: one line, at most 64 characters", g)))
			return
		}
		if seen[g] {
			writeJSON(w, 400, errBody(fmt.Errorf("GPU %q listed twice", g)))
			return
		}
		seen[g] = true
		gpus = append(gpus, g)
	}
	cfgMu.Lock()
	defer cfgMu.Unlock()
	c, err := h.load()
	if err != nil {
		writeJSON(w, 500, errBody(err))
		return
	}
	nd, ok := c.Nodes[name]
	if !ok {
		writeJSON(w, 404, errBody(fmt.Errorf("no node %q", name)))
		return
	}
	var inUse []string
	for sn, s := range c.Services {
		if s.Node != name {
			continue
		}
		for _, g := range s.GPUs {
			if !seen[g] {
				inUse = append(inUse, fmt.Sprintf("%s (used by %s)", g, sn))
			}
		}
	}
	if len(inUse) > 0 {
		sort.Strings(inUse)
		writeJSON(w, 409, errBody(fmt.Errorf("can't remove %s; untick it in those services first", strings.Join(inUse, ", "))))
		return
	}
	nd.GPUs = gpus
	c.Nodes[name] = nd
	if err := h.save(c); err != nil {
		writeJSON(w, 500, errBody(err))
		return
	}
	log.Printf("node %s GPUs: %s", name, strings.Join(gpus, ", "))
	writeJSON(w, 200, map[string]any{"ok": true, "gpus": gpus})
}

func (h *Hub) apiGetSettings(w http.ResponseWriter, r *http.Request) {
	c, err := h.load()
	if err != nil {
		writeJSON(w, 500, errBody(err))
		return
	}
	writeJSON(w, 200, map[string]any{"unitPrefix": c.Settings.Prefix(), "defaultUnitPrefix": proto.DefaultPrefix, "slots": c.Settings.Slots.withDefaults(), "autostartGPU": c.Settings.AutostartGPU})
}

// apiPutSettings changes hub settings. The unit prefix can only change while
// nothing is running and every node is reachable; otherwise units started
// under the old prefix would be orphaned (still running, invisible to the hub).
func (h *Hub) apiPutSettings(w http.ResponseWriter, r *http.Request) {
	var body struct {
		UnitPrefix   string `json:"unitPrefix"`
		Slots        *Slots `json:"slots"`
		AutostartGPU *bool  `json:"autostartGPU"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&body); err != nil {
		writeJSON(w, 400, errBody(err))
		return
	}
	if body.Slots != nil {
		if err := body.Slots.withDefaults().validate(); err != nil {
			writeJSON(w, 400, errBody(err))
			return
		}
	}
	if !proto.PrefixRE.MatchString(body.UnitPrefix) {
		writeJSON(w, 400, errBody(errors.New("prefix: lowercase letters, digits and dashes, ending in \"-\" (e.g. svchub-), max 32 characters")))
		return
	}
	cfgMu.Lock()
	defer cfgMu.Unlock()
	c, err := h.load()
	if err != nil {
		writeJSON(w, 500, errBody(err))
		return
	}
	if body.UnitPrefix != c.Settings.Prefix() {
		ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
		defer cancel()
		var running, offline []string
		for name, n := range c.Nodes {
			var info proto.Info
			if _, code, err := h.call(ctx, n, "GET", "/v1/info", nil, &info); err != nil || code != 200 {
				offline = append(offline, name)
			} else if len(info.Running) > 0 {
				running = append(running, info.Running...)
			}
		}
		sort.Strings(running)
		sort.Strings(offline)
		if len(offline) > 0 {
			writeJSON(w, 409, errBody(fmt.Errorf("can't check for running services on %s (offline); bring them online first", strings.Join(offline, ", "))))
			return
		}
		if len(running) > 0 {
			writeJSON(w, 409, errBody(fmt.Errorf("stop all services first (running: %s)", strings.Join(running, ", "))))
			return
		}
	}
	c.Settings.UnitPrefix = body.UnitPrefix
	if body.AutostartGPU != nil {
		c.Settings.AutostartGPU = *body.AutostartGPU
	}
	if body.Slots != nil {
		sl := body.Slots.withDefaults()
		for n, s := range c.Services {
			if s.Slot > sl.Count {
				writeJSON(w, 409, errBody(fmt.Errorf("%s uses slot %d; with %d slots, move it first", n, s.Slot, sl.Count)))
				return
			}
		}
		for n, l := range c.Links {
			if l.Slot > sl.Count {
				writeJSON(w, 409, errBody(fmt.Errorf("link %s uses slot %d; with %d slots, move it first", n, l.Slot, sl.Count)))
				return
			}
		}
		c.Settings.Slots = &sl
	}
	if err := h.save(c); err != nil {
		writeJSON(w, 500, errBody(err))
		return
	}
	h.prefix.Store(body.UnitPrefix)
	log.Printf("unit prefix set to %q", body.UnitPrefix)
	writeJSON(w, 200, map[string]any{"ok": true, "unitPrefix": body.UnitPrefix})
}

// apiWait: GET /api/services/{name}/wait?for=ready|stopped&timeout=SECONDS
func (h *Hub) apiWait(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	_, _, n, ok := h.lookup(w, name)
	if !ok {
		return
	}
	q := r.URL.Query()
	secs, err := strconv.Atoi(q.Get("timeout"))
	if err != nil || secs <= 0 || secs > 3600 {
		secs = 300
	}
	ctx, cancel := context.WithTimeout(r.Context(), time.Duration(secs+30)*time.Second)
	defer cancel()
	var res proto.Result
	_, code, err := h.call(ctx, n, "GET", fmt.Sprintf("/v1/units/%s/wait?for=%s&timeout=%d", name, url.QueryEscape(q.Get("for")), secs), nil, &res)
	if err != nil {
		writeJSON(w, 502, errBody(err))
		return
	}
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

func (h *Hub) apiPutLink(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	var l Link
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&l); err != nil {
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
	switch {
	case !proto.NameRE.MatchString(name):
		err = errors.New("name must be lowercase letters, digits and dashes")
	case c.Nodes[l.Node].Addr == "" && (l.Slot > 0 || strings.HasPrefix(l.URL, ":")):
		err = fmt.Errorf("unknown node %q", l.Node)
	case len(l.Label) > 64:
		err = errors.New("label: at most 64 characters")
	case l.Slot > 0 && l.URL != "":
		err = errors.New("set a slot or a URL, not both")
	case l.Slot == 0 && l.URL == "":
		err = errors.New("set a slot or a URL")
	case l.Slot > 0:
		err = c.checkSlot(l.Node, l.Slot, "link "+name)
	default:
		_, err = c.linkURL(l.URL, l.Node, 0)
	}
	if err != nil {
		writeJSON(w, 400, errBody(err))
		return
	}
	c.Links[name] = l
	if err := h.save(c); err != nil {
		writeJSON(w, 500, errBody(err))
		return
	}
	log.Printf("saved link %s", name)
	writeJSON(w, 200, map[string]bool{"ok": true})
}

func (h *Hub) apiDeleteLink(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	cfgMu.Lock()
	defer cfgMu.Unlock()
	c, err := h.load()
	if err != nil {
		writeJSON(w, 500, errBody(err))
		return
	}
	if _, ok := c.Links[name]; !ok {
		writeJSON(w, 404, errBody(fmt.Errorf("no link %q", name)))
		return
	}
	delete(c.Links, name)
	if err := h.save(c); err != nil {
		writeJSON(w, 500, errBody(err))
		return
	}
	log.Printf("deleted link %s", name)
	writeJSON(w, 200, map[string]bool{"ok": true})
}

// fromProxy: for requests a reverse proxy on this host forwards, use the
// client address and scheme it reports (rate limits, logs, secure cookies).
func fromProxy(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if ip := net.ParseIP(nodeHost(r.RemoteAddr)); ip != nil && ip.IsLoopback() {
			if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
				parts := strings.Split(xff, ",")
				if c := net.ParseIP(strings.TrimSpace(parts[len(parts)-1])); c != nil {
					r.RemoteAddr = net.JoinHostPort(c.String(), "0")
				}
			}
			if r.Header.Get("X-Forwarded-Proto") == "https" && r.TLS == nil {
				r.TLS = &tls.ConnectionState{} // marks the request as HTTPS (secure cookies)
			}
		}
		next.ServeHTTP(w, r)
	})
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

func logReq(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" {
			log.Printf("%s %s from %s", r.Method, r.URL.Path, r.RemoteAddr)
		}
		next.ServeHTTP(w, r)
	})
}
