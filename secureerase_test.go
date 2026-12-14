package main

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func secureEraseFixture(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	oldClass, oldBlock, oldNVMe := sysClassBlockDir, sysBlockDir, sysClassNVMeDir
	oldCommand, oldIdentify := secureEraseCommand, secureEraseIdentify
	oldZero, oldVerify := secureEraseZeroAndVerify, secureEraseVerifyZeroed
	oldMounts, oldSwaps := procMounts, procSwaps
	t.Cleanup(func() {
		sysClassBlockDir, sysBlockDir, sysClassNVMeDir = oldClass, oldBlock, oldNVMe
		secureEraseCommand, secureEraseIdentify = oldCommand, oldIdentify
		secureEraseZeroAndVerify, secureEraseVerifyZeroed = oldZero, oldVerify
		procMounts, procSwaps = oldMounts, oldSwaps
	})
	sysClassBlockDir, sysBlockDir = filepath.Join(root, "class"), filepath.Join(root, "block")
	sysClassNVMeDir = filepath.Join(root, "nvme")
	if err := os.MkdirAll(filepath.Join(sysClassNVMeDir, "nvme0", "nvme0n1"), 0o755); err != nil {
		t.Fatal(err)
	}
	secureEraseIdentify = func(name string, args ...string) (string, error) {
		if name != "nvme" || !reflect.DeepEqual(args, []string{"id-ctrl", "/dev/nvme0", "-o", "json"}) {
			t.Fatalf("unexpected identify command %s %v", name, args)
		}
		return `{"fna":0}`, nil
	}
	procMounts, procSwaps = filepath.Join(root, "mounts"), filepath.Join(root, "swaps")
	for _, path := range []string{procMounts, procSwaps} {
		if err := os.WriteFile(path, nil, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for _, dev := range []string{"sda", "sda1", "nvme0n1", "nvme0n1p1"} {
		if err := os.MkdirAll(filepath.Join(sysClassBlockDir, dev), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(sysClassBlockDir, dev, "size"), []byte("2048\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for _, dev := range []string{"sda", "nvme0n1"} {
		if err := os.MkdirAll(filepath.Join(sysBlockDir, dev), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(sysBlockDir, dev, "size"), []byte("2048\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

func callSecureErase(t *testing.T, dev string) (int, struct {
	Status string            `json:"status"`
	Error  string            `json:"error"`
	Data   map[string]string `json:"data"`
}) {
	t.Helper()
	rec := httptest.NewRecorder()
	handleDiskSecureErase(rec, httptest.NewRequest(http.MethodPost, "/disks/secure-erase/"+dev, nil))
	var answer struct {
		Status string            `json:"status"`
		Error  string            `json:"error"`
		Data   map[string]string `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &answer); err != nil {
		t.Fatalf("%s: %v: %s", dev, err, rec.Body.String())
	}
	return rec.Code, answer
}

// 586bb824af4e: neither a SATA nor an NVMe partition may reach a
// drive-scoped secure erase command.
func TestSecureEraseRefusesPartitions(t *testing.T) {
	secureEraseFixture(t)
	secureEraseCommand = func(string, ...string) (string, error) {
		t.Fatal("partition reached a command")
		return "", nil
	}
	for _, dev := range []string{"sda1", "nvme0n1p1"} {
		code, answer := callSecureErase(t, dev)
		if code != http.StatusBadRequest || !strings.Contains(answer.Error, "whole disks only") {
			t.Errorf("%s: %d %+v", dev, code, answer)
		}
	}
}

// d2df21a352bd: a busy disk or partition must be refused before the first
// format, discard or ATA security command.
func TestSecureEraseRefusesInUseDisk(t *testing.T) {
	for _, tc := range []struct {
		name, dev, mounts, swaps, holder, want string
	}{
		{"mounted partition", "sda", "/dev/sda1 /mnt ext4 rw 0 0\n", "", "", "/dev/sda1 is mounted on /mnt"},
		{"swap disk", "nvme0n1", "", "Filename Type Size Used Priority\n/dev/nvme0n1 partition 1024 0 -2\n", "", "/dev/nvme0n1 is active swap"},
		{"held partition", "sda", "", "", "dm-0", "/dev/sda1 is held by dm-0"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			secureEraseFixture(t)
			partDir := filepath.Join(sysBlockDir, "sda", "sda1")
			if err := os.MkdirAll(filepath.Join(partDir, "holders", tc.holder), 0o755); err != nil {
				t.Fatal(err)
			}
			for name, value := range map[string]string{"partition": "1\n", "start": "2048\n", "size": "1024\n"} {
				if err := os.WriteFile(filepath.Join(partDir, name), []byte(value), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			for path, value := range map[string]string{procMounts: tc.mounts, procSwaps: tc.swaps} {
				if err := os.WriteFile(path, []byte(value), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			secureEraseCommand = func(string, ...string) (string, error) {
				t.Fatal("in-use disk reached a command")
				return "", nil
			}
			secureEraseIdentify = secureEraseCommand
			code, answer := callSecureErase(t, tc.dev)
			if code != http.StatusConflict || !strings.Contains(answer.Error, tc.want) {
				t.Fatalf("code %d answer %+v, want %s", code, answer, tc.want)
			}
		})
	}
}

// eb5816cccbdd: these hdparm -I Security excerpts exercise the exact
// supported line, including tab spacing and other feature sections.
func TestATASecuritySupport(t *testing.T) {
	for _, tc := range []struct {
		name, identify string
		supported, enhanced bool
	}{
		{"supported", "Commands/features:\n\tSecurity Mode feature set supported\nSecurity:\n\tMaster password revision code = 65534\n\t\tsupported\n\t not enabled\n\t not locked\n\t not frozen\n\t\tsupported: enhanced erase\n\t2min for SECURITY ERASE UNIT\nChecksum: correct\n", true, true},
		{"not supported", "Commands/features:\n\tSecurity Mode feature set supported\nSecurity:\n\tMaster password revision code = 65534\n\t\tnot\tsupported\n\t not enabled\n\t not locked\nChecksum: correct\n", false, false},
		{"enabled and locked", "Security:\n\tMaster password revision code = 65534\n\t\tsupported\n\t\tenabled\n\t\tlocked\n\t not frozen\nChecksum: correct\n", true, false},
		{"no security section", "Commands/features:\n\tSecurity Mode feature set supported\n", false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			supported, enhanced := ataSecuritySupport(tc.identify)
			if supported != tc.supported || enhanced != tc.enhanced {
				t.Errorf("ataSecuritySupport = %t, %t; want %t, %t", supported, enhanced, tc.supported, tc.enhanced)
			}
		})
	}
}

func TestSecureEraseWithoutATASecurityZeroesDisk(t *testing.T) {
	secureEraseFixture(t)
	secureEraseIdentify = func(string, ...string) (string, error) {
		return "Security:\n\tMaster password revision code = 65534\n\t\tnot\tsupported\nChecksum: correct\n", nil
	}
	var calls []string
	secureEraseCommand = func(name string, args ...string) (string, error) {
		calls = append(calls, name+" "+strings.Join(args, " "))
		return "", nil
	}
	secureEraseZeroAndVerify = func(dev string, size int64) error {
		calls = append(calls, "zero "+dev)
		if dev != "/dev/sda" || size != 1<<20 {
			t.Fatalf("zero %s size %d", dev, size)
		}
		return nil
	}
	code, answer := callSecureErase(t, "sda")
	if code != http.StatusOK || answer.Data["method"] != "blkdiscard+zero (no ATA secure erase support)" || answer.Data["verified"] == "" {
		t.Fatalf("code %d answer %+v", code, answer)
	}
	if want := []string{"blkdiscard /dev/sda", "zero /dev/sda"}; !reflect.DeepEqual(calls, want) {
		t.Errorf("calls %v, want %v", calls, want)
	}
}

// 28d7f2f82135: FNA bits 0 and 1 can make a namespace format erase its
// siblings. Refuse before any format, discard, or zero write.
func TestNVMESecureEraseControllerScope(t *testing.T) {
	for _, tc := range []struct {
		name, identify string
		identifyErr    error
		withSibling    bool
		wantCode       int
		wantError      string
	}{
		{"controller-wide format", `{"fna":3}`, nil, true, 409, "nvme0n2"},
		{"controller-wide secure erase", `{"fna":2}`, nil, true, 409, "nvme0n2"},
		{"namespace-only format", `{"fna":0}`, nil, true, 200, ""},
		{"single namespace", `{"fna":3}`, nil, false, 200, ""},
		{"unknown FNA", `{}`, nil, false, 500, "Format NVM attributes"},
		{"identify failure", "", errors.New("identify failed"), false, 500, "identify failed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			secureEraseFixture(t)
			if tc.withSibling {
				if err := os.MkdirAll(filepath.Join(sysClassNVMeDir, "nvme0", "nvme0n2"), 0o755); err != nil {
					t.Fatal(err)
				}
			}
			secureEraseIdentify = func(name string, args ...string) (string, error) {
				if name != "nvme" || !reflect.DeepEqual(args, []string{"id-ctrl", "/dev/nvme0", "-o", "json"}) {
					t.Fatalf("unexpected identify command %s %v", name, args)
				}
				return tc.identify, tc.identifyErr
			}
			var commands []string
			secureEraseCommand = func(name string, args ...string) (string, error) {
				commands = append(commands, name+" "+strings.Join(args, " "))
				return "", nil
			}
			secureEraseVerifyZeroed = func(string, int64) error { return nil }
			code, answer := callSecureErase(t, "nvme0n1")
			if code != tc.wantCode || !strings.Contains(answer.Error, tc.wantError) {
				t.Fatalf("code %d answer %+v", code, answer)
			}
			if tc.wantCode != 200 && len(commands) != 0 {
				t.Errorf("refused request ran commands: %v", commands)
			}
			if tc.wantCode == 200 && !reflect.DeepEqual(commands, []string{"nvme format /dev/nvme0n1 --ses=1"}) {
				t.Errorf("safe request commands: %v", commands)
			}
		})
	}
}

// 3cb5ee3a687f, b86ffad0ffc5: a nonzero format read-back is followed by
// a full zero write and verification, as is a failed format.
func TestNVMESecureEraseVerification(t *testing.T) {
	for _, tc := range []struct {
		name         string
		formatFails  bool
		discardFails bool
		verifyFails  bool
		zeroFails    bool
		wantCode     int
		wantMethod   string
		wantCalls    []string
	}{
		{"format success", false, false, false, false, 200, "nvme-format", []string{"nvme format /dev/nvme0n1 --ses=1", "verify /dev/nvme0n1"}},
		{"nonzero format read-back", false, false, true, false, 200, "nvme-format+zero", []string{"nvme format /dev/nvme0n1 --ses=1", "verify /dev/nvme0n1", "zero /dev/nvme0n1"}},
		{"nonzero format read-back, zero fails", false, false, true, true, 500, "nvme-format+zero", []string{"nvme format /dev/nvme0n1 --ses=1", "verify /dev/nvme0n1", "zero /dev/nvme0n1"}},
		{"fallback", true, false, false, false, 200, "blkdiscard+zero (nvme format failed)", []string{"nvme format /dev/nvme0n1 --ses=1", "blkdiscard /dev/nvme0n1", "zero /dev/nvme0n1"}},
		{"discard fails but zero succeeds", true, true, false, false, 200, "blkdiscard+zero (nvme format failed)", []string{"nvme format /dev/nvme0n1 --ses=1", "blkdiscard /dev/nvme0n1", "zero /dev/nvme0n1"}},
		{"fallback zero fails", true, false, false, true, 500, "blkdiscard+zero (nvme format failed)", []string{"nvme format /dev/nvme0n1 --ses=1", "blkdiscard /dev/nvme0n1", "zero /dev/nvme0n1"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			secureEraseFixture(t)
			var calls []string
			secureEraseCommand = func(name string, args ...string) (string, error) {
				calls = append(calls, name+" "+strings.Join(args, " "))
				if name == "nvme" && tc.formatFails {
					return "format refused", errors.New("format refused")
				}
				if name == "blkdiscard" && tc.discardFails {
					return "discard refused", errors.New("discard refused")
				}
				return "", nil
			}
			secureEraseZeroAndVerify = func(dev string, size int64) error {
				calls = append(calls, "zero "+dev)
				if dev != "/dev/nvme0n1" || size != 1<<20 { t.Fatalf("zero %s size %d", dev, size) }
				if tc.zeroFails { return errors.New("write failed") }
				return nil
			}
			secureEraseVerifyZeroed = func(dev string, size int64) error {
				calls = append(calls, "verify "+dev)
				if dev != "/dev/nvme0n1" || size != 1<<20 { t.Fatalf("verify %s size %d", dev, size) }
				if tc.verifyFails { return errors.New("not zero") }
				return nil
			}
			code, answer := callSecureErase(t, "nvme0n1")
			if code != tc.wantCode || answer.Data["method"] != tc.wantMethod {
				t.Fatalf("code %d answer %+v calls %v", code, answer, calls)
			}
			if tc.wantCode == 200 && answer.Data["verified"] == "" {
				t.Fatalf("success without verified: %+v", answer)
			}
			if tc.wantCode == 500 && answer.Data["verified"] != "" {
				t.Fatalf("failed verification claimed success: %+v", answer)
			}
			if !reflect.DeepEqual(calls, tc.wantCalls) {
				t.Errorf("calls %v, want %v", calls, tc.wantCalls)
			}
			if tc.verifyFails && answer.Data["format_readback"] != "not zero" {
				t.Errorf("missing format read-back reason: %+v", answer)
			}
			if tc.verifyFails && tc.wantCode == 200 && answer.Data["zero"] != "success" {
				t.Errorf("successful zero-fill missing from answer: %+v", answer)
			}
		})
	}
}

// 8003abf00669: after setting the password, both the standard failure and
// enhanced plus standard failure attempt security-disable. A failed cleanup
// must name the password required to recover the disk.
func TestATAEraseFailureDisablesPassword(t *testing.T) {
	for _, tc := range []struct {
		name string
		enhanced bool
		disableFails bool
		want []string
	}{
		{"standard", false, false, []string{"--security-set-pass", "--security-erase", "--security-disable"}},
		{"enhanced then standard", true, false, []string{"--security-set-pass", "--security-erase-enhanced", "--security-erase", "--security-disable"}},
		{"cleanup fails", false, true, []string{"--security-set-pass", "--security-erase", "--security-disable"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			secureEraseFixture(t)
			hdparm := "Security:\n supported\n"
			if tc.enhanced { hdparm += " supported: enhanced erase\n" }
			secureEraseIdentify = func(string, ...string) (string, error) { return hdparm, nil }
			var calls []string
			secureEraseCommand = func(name string, args ...string) (string, error) {
				if name != "hdparm" || len(args) != 5 || args[0] != "--user-master" || args[1] != "u" || args[3] != "Erase" || args[4] != "/dev/sda" {
					t.Fatalf("unexpected command %s %v", name, args)
				}
				calls = append(calls, args[2])
				if args[2] == "--security-set-pass" { return "", nil }
				if args[2] == "--security-disable" && !tc.disableFails { return "", nil }
				return "command refused", errors.New("command refused")
			}
			code, answer := callSecureErase(t, "sda")
			if code != 500 || !reflect.DeepEqual(calls, tc.want) {
				t.Fatalf("code %d answer %+v commands %v, want %v", code, answer, calls, tc.want)
			}
			if tc.disableFails {
				if !strings.Contains(answer.Error, "'Erase'") || answer.Data["security_disable"] != "command refused" {
					t.Errorf("failed cleanup hid recovery instructions: %+v", answer)
				}
			} else if answer.Data["security_disable"] != "success" {
				t.Errorf("cleanup not reported: %+v", answer)
			}
		})
	}
}
