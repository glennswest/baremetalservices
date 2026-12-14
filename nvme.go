package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

var sysClassNVMeDir = "/sys/class/nvme"

var nvmeNamespaceName = regexp.MustCompile(`^(nvme[0-9]+)n[0-9]+$`)

// nvmeFormatSiblings checks whether Format NVM or its secure erase can affect
// every namespace on the controller. A missing capability or namespace list
// cannot establish that a destructive format is confined to the named disk.
func nvmeFormatSiblings(dev string) ([]string, error) {
	match := nvmeNamespaceName.FindStringSubmatch(dev)
	if match == nil {
		return nil, fmt.Errorf("invalid NVMe namespace %q", dev)
	}
	controller := match[1]
	out, err := secureEraseIdentify("nvme", "id-ctrl", "/dev/"+controller, "-o", "json")
	if err != nil {
		return nil, fmt.Errorf("identify controller %s: %w", controller, err)
	}
	var identify struct {
		FNA *uint64 `json:"fna"`
	}
	if err := json.Unmarshal([]byte(out), &identify); err != nil || identify.FNA == nil {
		return nil, fmt.Errorf("cannot read Format NVM attributes for %s", controller)
	}
	if *identify.FNA&3 == 0 {
		return nil, nil
	}
	entries, err := os.ReadDir(filepath.Join(sysClassNVMeDir, controller))
	if err != nil {
		return nil, fmt.Errorf("list namespaces of %s: %w", controller, err)
	}
	var siblings []string
	found := false
	for _, entry := range entries {
		name := entry.Name()
		if parts := nvmeNamespaceName.FindStringSubmatch(name); parts == nil || parts[1] != controller {
			continue
		}
		if name == dev {
			found = true
		} else {
			siblings = append(siblings, name)
		}
	}
	if !found {
		return nil, fmt.Errorf("namespace %s missing from %s", dev, controller)
	}
	return siblings, nil
}

// parseNVMeSmartLog reads `nvme smart-log` text output: the temperature and
// power-on hours as printed, and the health the way smartctl derives it for
// NVMe (finding be3bdc3dcdf0): "PASSED" when critical_warning is 0,
// "FAILED" when any warning bit is set (spare below threshold, temperature,
// reliability degraded, read-only, volatile backup failed), and "" (unknown)
// when critical_warning is not in the output or cannot be read.
func parseNVMeSmartLog(out string) (temperature, powerOnHours, health string) {
	for _, line := range strings.Split(out, "\n") {
		key, val, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		key = strings.TrimSpace(key)
		val = strings.TrimSpace(val)
		switch key {
		case "temperature":
			temperature = val
		case "power_on_hours":
			powerOnHours = val
		case "critical_warning":
			// "0", "0x4", or "0x4 ..." in some nvme-cli versions
			f := strings.Fields(val)
			if len(f) == 0 {
				continue
			}
			n, err := strconv.ParseUint(f[0], 0, 8)
			switch {
			case err != nil:
				health = ""
			case n == 0:
				health = "PASSED"
			default:
				health = "FAILED"
			}
		}
	}
	return temperature, powerOnHours, health
}
