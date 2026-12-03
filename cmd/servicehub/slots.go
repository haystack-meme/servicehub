package main

// Port slots, template variables, static links and the public (read-only) view.
//
// A node has a fixed block of port slots (settings.slots). Slot N of a node is
// served to the network on publicBase+N (by a reverse proxy set up once, e.g.
// nginx, see deploy/nginx-slots.sh) and forwarded to 127.0.0.1:internalBase+N,
// where the service listens. A service that takes a slot gets both ports as
// template variables, so nothing but the hub config changes when services move.

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/haystack-meme/servicehub/internal/proto"
)

type Slots struct {
	Count        int    `json:"count,omitempty"`        // slots per node; default 20
	PublicBase   int    `json:"publicBase,omitempty"`   // slot N is public port publicBase+N; default 9000
	InternalBase int    `json:"internalBase,omitempty"` // ...and listens on 127.0.0.1:internalBase+N; default 19000
	Scheme       string `json:"scheme,omitempty"`       // scheme of the public ports; default https
}

func (s *Slots) withDefaults() Slots {
	out := Slots{Count: 20, PublicBase: 9000, InternalBase: 19000, Scheme: "https"}
	if s == nil {
		return out
	}
	if s.Count > 0 {
		out.Count = s.Count
	}
	if s.PublicBase > 0 {
		out.PublicBase = s.PublicBase
	}
	if s.InternalBase > 0 {
		out.InternalBase = s.InternalBase
	}
	if s.Scheme != "" {
		out.Scheme = s.Scheme
	}
	return out
}

func (s Slots) validate() error {
	if s.Count < 1 || s.Count > 200 {
		return errors.New("slots: count must be 1-200")
	}
	for _, b := range []int{s.PublicBase, s.InternalBase} {
		if b < 1 || b+s.Count > 65535 {
			return errors.New("slots: port base out of range")
		}
	}
	lo1, hi1, lo2, hi2 := s.PublicBase+1, s.PublicBase+s.Count, s.InternalBase+1, s.InternalBase+s.Count
	if lo1 <= hi2 && lo2 <= hi1 {
		return errors.New("slots: public and internal port ranges overlap")
	}
	if s.Scheme != "http" && s.Scheme != "https" {
		return errors.New("slots: scheme must be http or https")
	}
	return nil
}

// Link is a web interface that isn't a Service Hub service (e.g. a permanent
// app, or the hub itself). With a slot it reserves that slot on its node.
type Link struct {
	Node        string `json:"node,omitempty"`
	Slot        int    `json:"slot,omitempty"`
	URL         string `json:"url,omitempty"`   // when there is no slot
	Label       string `json:"label,omitempty"` // shown instead of the name; need not be unique
	Description string `json:"description,omitempty"`
}

// ---- port refs: a check's tcp port may be a number or a template ----

// PortRef holds a TCP port as written in the config: a number, or a string
// such as "{{port}}". It marshals back to a number when it is one.
type PortRef string

func (p *PortRef) UnmarshalJSON(b []byte) error {
	var n json.Number
	if err := json.Unmarshal(b, &n); err == nil {
		*p = PortRef(n.String())
		return nil
	}
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return errors.New("tcp: a port number or a template like \"{{port}}\"")
	}
	*p = PortRef(s)
	return nil
}

func (p PortRef) MarshalJSON() ([]byte, error) {
	if n, err := strconv.Atoi(string(p)); err == nil {
		return json.Marshal(n)
	}
	return json.Marshal(string(p))
}

// CheckDef is a ready/stopped check as stored in the hub config: the agent's
// proto.Check, with template variables allowed in every value.
type CheckDef struct {
	HTTP     string  `json:"http,omitempty"`
	TCP      PortRef `json:"tcp,omitempty"`
	Cmd      string  `json:"cmd,omitempty"`
	Timeout  int     `json:"timeout,omitempty"`
	Interval int     `json:"interval,omitempty"`
}

func (c *CheckDef) resolve(v map[string]string) (*proto.Check, error) {
	if c == nil {
		return nil, nil
	}
	out := &proto.Check{Timeout: c.Timeout, Interval: c.Interval}
	var err error
	if out.HTTP, err = expand(c.HTTP, v); err != nil {
		return nil, err
	}
	if out.Cmd, err = expand(c.Cmd, v); err != nil {
		return nil, err
	}
	if c.TCP != "" {
		t, err := expand(string(c.TCP), v)
		if err != nil {
			return nil, err
		}
		if out.TCP, err = strconv.Atoi(strings.TrimSpace(t)); err != nil {
			return nil, fmt.Errorf("tcp %q is not a port number", t)
		}
	}
	return out, out.Validate()
}

// ---- templates ----

var tmplRE = regexp.MustCompile(`\{\{\s*([^{}]*?)\s*\}\}`)
var varNameRE = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9_]{0,63}$`)
var builtinVars = []string{"name", "node", "host", "slot", "port", "publicPort"}

// expand replaces {{var}} in s; unknown variables are an error.
func expand(s string, v map[string]string) (string, error) {
	var err error
	out := tmplRE.ReplaceAllStringFunc(s, func(m string) string {
		k := tmplRE.FindStringSubmatch(m)[1]
		val, ok := v[k]
		if !ok && err == nil {
			if k == "port" || k == "publicPort" || k == "slot" {
				err = fmt.Errorf("{{%s}} needs a port slot (pick one for the service)", k)
			} else {
				err = fmt.Errorf("unknown variable {{%s}} (built in: %s; or define it under variables)", k, strings.Join(builtinVars, ", "))
			}
		}
		return val
	})
	return out, err
}

func nodeHost(addr string) string {
	h, _, err := net.SplitHostPort(addr)
	if err != nil {
		return addr
	}
	return h
}

// vars is everything a service's templates can use.
func (c *Config) vars(name string, s Service) map[string]string {
	v := map[string]string{"name": name, "node": s.Node, "host": nodeHost(c.Nodes[s.Node].Addr)}
	if s.Slot > 0 {
		sl := c.Settings.Slots.withDefaults()
		v["slot"] = strconv.Itoa(s.Slot)
		v["port"] = strconv.Itoa(sl.InternalBase + s.Slot)
		v["publicPort"] = strconv.Itoa(sl.PublicBase + s.Slot)
	}
	for k, val := range s.Vars {
		v[k] = val
	}
	return v
}

// resolved is a service with every template expanded: what actually runs.
type resolved struct {
	Argv       []string
	Workdir    string
	Env        map[string]string
	Properties map[string]string
	Ready      *proto.Check
	Stopped    *proto.Check
	Link       string
}

func (c *Config) resolve(name string, s Service) (*resolved, error) {
	v := c.vars(name, s)
	r := &resolved{}
	argv, err := splitArgs(s.Cmd)
	if err != nil {
		return nil, err
	}
	for _, a := range argv {
		x, err := expand(a, v)
		if err != nil {
			return nil, fmt.Errorf("command: %v", err)
		}
		r.Argv = append(r.Argv, x)
	}
	if r.Workdir, err = expand(def(s.Workdir, c.Defaults.Workdir), v); err != nil {
		return nil, fmt.Errorf("workdir: %v", err)
	}
	expandMap := func(what string, m map[string]string) (map[string]string, error) {
		if len(m) == 0 {
			return m, nil
		}
		out := map[string]string{}
		for k, val := range m {
			x, err := expand(val, v)
			if err != nil {
				return nil, fmt.Errorf("%s %s: %v", what, k, err)
			}
			out[k] = x
		}
		return out, nil
	}
	if r.Env, err = expandMap("env", merge(c.Defaults.Env, s.Env)); err != nil {
		return nil, err
	}
	if r.Properties, err = expandMap("property", merge(c.Defaults.Properties, s.Properties)); err != nil {
		return nil, err
	}
	if r.Ready, err = s.Ready.resolve(v); err != nil {
		return nil, fmt.Errorf("ready %v", err)
	}
	if r.Stopped, err = s.Stopped.resolve(v); err != nil {
		return nil, fmt.Errorf("stopped %v", err)
	}
	u := s.URL
	if u == "" && s.Slot > 0 {
		u = "/" // a slotted service links to its public port by default
	}
	if u != "" {
		x, err := expand(u, v)
		if err != nil {
			return nil, fmt.Errorf("link: %v", err)
		}
		if r.Link, err = c.linkURL(x, s.Node, s.Slot); err != nil {
			return nil, err
		}
	}
	return r, nil
}

// linkURL resolves a link: "/path" = the slot's public port, ":port[/path]" =
// a port on the node, or a full http(s) URL.
func (c *Config) linkURL(u, node string, slot int) (string, error) {
	host := nodeHost(c.Nodes[node].Addr)
	if strings.HasPrefix(u, "/") {
		if slot == 0 {
			return "", errors.New("link: a path alone needs a port slot")
		}
		sl := c.Settings.Slots.withDefaults()
		return sl.Scheme + "://" + net.JoinHostPort(host, strconv.Itoa(sl.PublicBase+slot)) + u, nil
	}
	return serviceLink(u, c.Nodes[node].Addr)
}

// slotOwners maps "node/slot" to who holds it (service or link name).
func (c *Config) slotOwners() map[string]string {
	m := map[string]string{}
	for n, s := range c.Services {
		if s.Slot > 0 {
			m[fmt.Sprintf("%s/%d", s.Node, s.Slot)] = n
		}
	}
	for n, l := range c.Links {
		if l.Slot > 0 {
			m[fmt.Sprintf("%s/%d", l.Node, l.Slot)] = "link " + n
		}
	}
	return m
}

func (c *Config) checkSlot(node string, slot int, self string) error {
	if slot == 0 {
		return nil
	}
	sl := c.Settings.Slots.withDefaults()
	if slot < 1 || slot > sl.Count {
		return fmt.Errorf("slot must be 1-%d", sl.Count)
	}
	if o, ok := c.slotOwners()[fmt.Sprintf("%s/%d", node, slot)]; ok && o != self {
		return fmt.Errorf("slot %d on %s is taken by %s", slot, node, o)
	}
	return nil
}

func validateVars(v map[string]string) error {
	for k := range v {
		if !varNameRE.MatchString(k) {
			return fmt.Errorf("variable name %q: letters, digits and _, starting with a letter", k)
		}
		for _, b := range builtinVars {
			if k == b {
				return fmt.Errorf("variable {{%s}} is built in", k)
			}
		}
	}
	return nil
}

// ---- views ----

type linkView struct {
	Name string `json:"name"`
	Link
	Href       string `json:"href,omitempty"`
	PublicPort int    `json:"publicPort,omitempty"`
}

func (c *Config) linkViews() []linkView {
	out := []linkView{}
	sl := c.Settings.Slots.withDefaults()
	for n, l := range c.Links {
		v := linkView{Name: n, Link: l}
		if l.Slot > 0 {
			v.PublicPort = sl.PublicBase + l.Slot
			v.Href, _ = c.linkURL("/", l.Node, l.Slot)
		} else if l.URL != "" {
			v.Href, _ = c.linkURL(l.URL, l.Node, 0)
		}
		out = append(out, v)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// publicService is what the read-only home page shows of a service: no
// command, environment, user or paths (they can hold secrets).
type publicService struct {
	Name        string        `json:"name"`
	Node        string        `json:"node"`
	Description string        `json:"description,omitempty"`
	GPUs        []string      `json:"gpus,omitempty"`
	Slot        int           `json:"slot,omitempty"`
	PublicPort  int           `json:"publicPort,omitempty"`
	Autostart   bool          `json:"autostart,omitempty"`
	Link        string        `json:"link,omitempty"`
	Status      *publicStatus `json:"status,omitempty"`
	Error       string        `json:"error,omitempty"`
}

type publicStatus struct {
	State  string `json:"state"`
	Health string `json:"health,omitempty"`
	Since  string `json:"since,omitempty"`
}

func publicView(svcs []serviceView) []publicService {
	out := make([]publicService, 0, len(svcs))
	for _, s := range svcs {
		p := publicService{Name: s.Name, Node: s.Node, Description: s.Description, GPUs: s.GPUs, Slot: s.Slot, PublicPort: s.PublicPort, Autostart: s.Autostart, Link: s.Link}
		if s.Status != nil {
			p.Status = &publicStatus{State: s.Status.State, Health: s.Status.Health, Since: s.Status.Since}
		}
		if s.Error != "" {
			p.Error = "unavailable"
		}
		out = append(out, p)
	}
	return out
}
