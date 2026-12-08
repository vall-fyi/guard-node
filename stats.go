package main

import (
	"os"
	"runtime"
	"strconv"
	"strings"
)

// sysStats: load, CPUs and memory for the heartbeat (Linux reads /proc; elsewhere CPUs only).
func sysStats() M {
	m := M{"cpus": runtime.NumCPU()}
	if b, err := os.ReadFile("/proc/loadavg"); err == nil {
		if f := strings.Fields(string(b)); len(f) > 0 {
			if v, err := strconv.ParseFloat(f[0], 64); err == nil {
				m["load"] = v
			}
		}
	}
	if b, err := os.ReadFile("/proc/meminfo"); err == nil {
		for _, l := range strings.Split(string(b), "\n") {
			f := strings.Fields(l)
			if len(f) < 2 {
				continue
			}
			kb, _ := strconv.Atoi(f[1])
			switch f[0] {
			case "MemTotal:":
				m["memTotal"] = kb / 1024
			case "MemAvailable:":
				m["memFree"] = kb / 1024
			}
		}
	}
	return m
}
