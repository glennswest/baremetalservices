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
	oldClass, oldBlock := sysClassBlockDir, sysBlockDir
	oldCommand, oldIdentify := secureEraseCommand, secureEraseIdentify
	oldZero, oldVerify := secureEraseZeroAndVerify, secureEraseVerifyZeroed
	t.Cleanup(func() {
		sysClassBlockDir, sysBlockDir = oldClass, oldBlock
		secureEraseCommand, secureEraseIdentify = oldCommand, oldIdentify
		secureEraseZeroAndVerify, secureEraseVerifyZeroed = oldZero, oldVerify
	})
	sysClassBlockDir, sysBlockDir = filepath.Join(root, "class"), filepath.Join(root, "block")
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

// 3cb5ee3a687f: format success is sampled; format failure may return 200
// only after a full zero write and read-back, regardless of discard support.
func TestNVMESecureEraseVerification(t *testing.T) {
	for _, tc := range []struct {
		name string
		formatFails bool
		discardFails bool
		verifyFails bool
		wantCode int
		wantMethod string
	}{
		{"format success", false, false, false, 200, "nvme-format"},
		{"format verification fails", false, false, true, 500, "nvme-format"},
		{"fallback", true, false, false, 200, "blkdiscard+zero (nvme format failed)"},
		{"discard fails but zero succeeds", true, true, false, 200, "blkdiscard+zero (nvme format failed)"},
		{"fallback zero fails", true, false, true, 500, "blkdiscard+zero (nvme format failed)"},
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
				if tc.verifyFails { return errors.New("write failed") }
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
			last := "verify /dev/nvme0n1"
			if tc.formatFails { last = "zero /dev/nvme0n1" }
			if calls[len(calls)-1] != last {
				t.Errorf("last call %q, want %q", calls[len(calls)-1], last)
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
