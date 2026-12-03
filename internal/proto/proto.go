// Package proto holds the JSON types shared by hub and agent.
package proto

import (
	"errors"
	"regexp"
	"strings"
)

const Version = "1.3.0"

// NameRE limits service names; the unit is <agent prefix><name>.service.
var NameRE = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)

// DefaultPrefix is the agent's default unit name prefix.
const DefaultPrefix = "svchub-"

// PrefixRE: lowercase letters, digits and dashes, ending in "-" (max 32).
var PrefixRE = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,30}-$`)

// BaseRE matches prefix+name (a unit name without ".service").
var BaseRE = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,95}$`)

// Spec is what the hub sends to start a service.
type Spec struct {
	Cmd        []string          `json:"cmd"`
	Workdir    string            `json:"workdir,omitempty"`
	User       string            `json:"user,omitempty"`   // required: Unix user to run as
	Groups     string            `json:"groups,omitempty"` // supplementary groups, space separated
	Env        map[string]string `json:"env,omitempty"`
	Properties map[string]string `json:"properties,omitempty"` // extra systemd-run -p
	Ready      *Check            `json:"ready,omitempty"`      // when is it fully started
	Stopped    *Check            `json:"stopped,omitempty"`    // extra condition for fully stopped
}

// Check is a readiness (or stopped) probe, run by the agent on the node.
// Exactly one of HTTP, TCP, Cmd is set.
//
//	HTTP ":8080/health" (= http://127.0.0.1:8080/health) or a full URL:
//	     ready = answers 2xx/3xx; stopped = no answer
//	TCP  8080: ready = port accepts connections; stopped = it doesn't
//	Cmd  shell snippet run as the service user: exit 0 = ready / stopped
type Check struct {
	HTTP     string `json:"http,omitempty"`
	TCP      int    `json:"tcp,omitempty"`
	Cmd      string `json:"cmd,omitempty"`
	Timeout  int    `json:"timeout,omitempty"`  // seconds; default 120 (ready) / 30 (stopped)
	Interval int    `json:"interval,omitempty"` // seconds between checks; default 1
}

func (c *Check) Validate() error {
	n := 0
	if c.HTTP != "" {
		n++
	}
	if c.TCP != 0 {
		n++
		if c.TCP < 1 || c.TCP > 65535 {
			return errors.New("check: tcp port out of range")
		}
	}
	if c.Cmd != "" {
		n++
	}
	if n != 1 {
		return errors.New("check: set exactly one of http, tcp, cmd")
	}
	if c.Timeout < 0 || c.Timeout > 86400 || c.Interval < 0 || c.Interval > 3600 {
		return errors.New("check: timeout/interval out of range")
	}
	if c.HTTP != "" && !strings.HasPrefix(c.HTTP, ":") && !strings.HasPrefix(c.HTTP, "http://") && !strings.HasPrefix(c.HTTP, "https://") {
		return errors.New("check: http must be :port/path or a full http(s) URL")
	}
	return nil
}

// Health values in Status.Health.
const (
	HealthStarting  = "starting"  // running, ready check not passed yet
	HealthReady     = "ready"     // ready check passed (and keeps passing)
	HealthUnhealthy = "unhealthy" // was ready, check now failing
	HealthTimeout   = "timeout"   // never became ready within the timeout
)

type Status struct {
	Unit      string `json:"unit"`
	State     string `json:"state"` // active, inactive, failed, activating, ...
	Sub       string `json:"sub"`
	PID       int    `json:"pid,omitempty"`
	Since     string `json:"since,omitempty"`
	Restarts  int    `json:"restarts"`
	Result    string `json:"result,omitempty"`
	Transient bool   `json:"transient"`
	UnitFile  string `json:"unitFile,omitempty"`
	MemBytes  uint64 `json:"memBytes,omitempty"`

	Health      string `json:"health,omitempty"` // "" = no ready check or not running
	HealthSince string `json:"healthSince,omitempty"`
	CheckError  string `json:"checkError,omitempty"` // last failing check result
}

type Info struct {
	Hostname  string     `json:"hostname"`
	Version   string     `json:"version"`
	UptimeSec float64    `json:"uptimeSec"`
	Load      [3]float64 `json:"load"`
	MemTotal  uint64     `json:"memTotal"`
	MemAvail  uint64     `json:"memAvail"`
	CPUs      int        `json:"cpus"`
	Running   []string   `json:"running"` // active managed units
	Prefix    string     `json:"prefix"`
	BootID    string     `json:"bootId,omitempty"` // changes on every boot (agents 1.3+)
}

type Result struct {
	OK      bool     `json:"ok"`
	Already bool     `json:"already,omitempty"`
	Error   string   `json:"error,omitempty"`
	Status  *Status  `json:"status,omitempty"`
	Stopped []string `json:"stopped,omitempty"` // hub only: services stopped first because they share a GPU
}
