// Package proto holds the JSON types shared by hub and agent.
package proto

import "regexp"

const Version = "1.0.0"

// NameRE limits service names; the unit is <agent prefix><name>.service.
var NameRE = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)

// DefaultPrefix is the agent's default unit name prefix.
const DefaultPrefix = "servicehub-"

var PrefixRE = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]*-$`)

// Spec is what the hub sends to start a service.
type Spec struct {
	Cmd        []string          `json:"cmd"`
	Workdir    string            `json:"workdir,omitempty"`
	User       string            `json:"user,omitempty"`   // required: Unix user to run as
	Groups     string            `json:"groups,omitempty"` // supplementary groups, space separated
	Env        map[string]string `json:"env,omitempty"`
	Properties map[string]string `json:"properties,omitempty"` // extra systemd-run -p
}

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
}

type Info struct {
	Hostname   string   `json:"hostname"`
	Version    string   `json:"version"`
	UptimeSec  float64  `json:"uptimeSec"`
	Load       [3]float64 `json:"load"`
	MemTotal   uint64   `json:"memTotal"`
	MemAvail   uint64   `json:"memAvail"`
	CPUs       int      `json:"cpus"`
	Running    []string `json:"running"` // active managed units
	Prefix     string   `json:"prefix"`
}

type Result struct {
	OK      bool   `json:"ok"`
	Already bool   `json:"already,omitempty"`
	Error   string `json:"error,omitempty"`
	Status  *Status `json:"status,omitempty"`
}
