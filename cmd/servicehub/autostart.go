package main

// Start at boot: services with "autostart" are started by the hub whenever
// their node has booted since the hub last started them. Each node's boot
// time (now - uptime, from the agent) is remembered in state.json next to the
// config, so a hub restart doesn't restart services that were stopped by hand,
// and a node that rebooted while the hub was down is caught up when it returns.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"

	"github.com/haystack-meme/servicehub/internal/proto"
)

const bootSlack = 30 // seconds; boot times closer than this are the same boot

type hubState struct {
	Boots map[string]string `json:"boots"` // node -> boot (agent boot id, or boot time for old agents) whose autostart is done
}

type autostarter struct {
	h     *Hub
	path  string
	mu    sync.Mutex
	st    hubState
	tries map[string]int // service -> failed attempts during the current boot
}

func newAutostarter(h *Hub) *autostarter {
	a := &autostarter{h: h, path: filepath.Join(filepath.Dir(h.path), "state.json"), tries: map[string]int{}}
	a.st.Boots = map[string]string{}
	if b, err := os.ReadFile(a.path); err == nil {
		if err := json.Unmarshal(b, &a.st); err != nil {
			log.Printf("autostart: %s: %v (starting fresh)", a.path, err)
		}
		if a.st.Boots == nil {
			a.st.Boots = map[string]string{}
		}
	}
	return a
}

func (a *autostarter) save() {
	b, _ := json.MarshalIndent(a.st, "", "  ")
	tmp := a.path + ".tmp"
	if err := os.WriteFile(tmp, append(b, '\n'), 0o644); err == nil {
		os.Rename(tmp, a.path)
	} else {
		log.Printf("autostart: save %s: %v", a.path, err)
	}
}

func (a *autostarter) run() {
	time.Sleep(3 * time.Second) // let the agents answer first
	for {
		a.tick()
		time.Sleep(15 * time.Second)
	}
}

func (a *autostarter) tick() {
	c, err := a.h.load()
	if err != nil {
		return
	}
	byNode := map[string][]string{}
	for name, s := range c.Services {
		if s.Autostart {
			byNode[s.Node] = append(byNode[s.Node], name)
		}
	}
	for node, names := range byNode {
		n, ok := c.Nodes[node]
		if !ok {
			continue
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		var info proto.Info
		_, code, err := a.h.call(ctx, n, "GET", "/v1/info", nil, &info)
		cancel()
		if err != nil || code != 200 {
			continue // offline: try again when it's back
		}
		bootAt := time.Now().Unix() - int64(info.UptimeSec)
		boot := info.BootID
		a.mu.Lock()
		done := a.st.Boots[node]
		a.mu.Unlock()
		if boot == "" { // old agent: boot time from uptime
			boot = fmt.Sprintf("t%d", bootAt)
			var t int64
			if _, err := fmt.Sscanf(done, "t%d", &t); err == nil && abs64(bootAt-t) < bootSlack {
				continue
			}
		} else if done == boot {
			continue // this boot is handled
		}
		sort.Strings(names)
		allOK := true
		for _, name := range names {
			if err := a.start(name); err != nil {
				a.mu.Lock()
				a.tries[name]++
				t := a.tries[name]
				a.mu.Unlock()
				log.Printf("autostart %s@%s (boot %s): attempt %d failed: %v", name, node, time.Unix(bootAt, 0).Format(time.RFC3339), t, err)
				if t < 5 {
					allOK = false
				}
			} else {
				a.mu.Lock()
				delete(a.tries, name)
				a.mu.Unlock()
			}
		}
		if allOK {
			a.mu.Lock()
			a.st.Boots[node] = boot
			a.save()
			a.mu.Unlock()
		}
	}
}

// start starts one autostart service the same way the API does; a service
// that is already running counts as started.
func (a *autostarter) start(name string) error {
	c, err := a.h.load()
	if err != nil {
		return err
	}
	s, ok := c.Services[name]
	if !ok || !s.Autostart {
		return nil // removed or unticked meanwhile
	}
	if err := c.autostartAllowed(s); err != nil {
		return err
	}
	res, err := a.h.startService(context.Background(), c, name, s)
	if err != nil {
		return err
	}
	if !res.OK {
		return errors.New(res.Error)
	}
	if res.Already {
		log.Printf("autostart %s@%s: already running", name, s.Node)
	} else {
		log.Printf("autostart %s@%s: started", name, s.Node)
	}
	return nil
}

// autostartAllowed applies the GPU rule: unless settings allow it, services
// that use a GPU never start by themselves.
func (c *Config) autostartAllowed(s Service) error {
	if s.Autostart && len(s.GPUs) > 0 && !c.Settings.AutostartGPU {
		return fmt.Errorf("services that use a GPU can't start at boot (Settings: allow it)")
	}
	return nil
}

func abs64(x int64) int64 {
	if x < 0 {
		return -x
	}
	return x
}
