package main

import (
	"bytes"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// Normal multipart fields still reach the handlers that call ParseForm or
// FormValue after the Go toolchain update. Invalid values stop before I/O.
func TestMultipartFormHandlers(t *testing.T) {
	for _, tc := range []struct {
		name, path, field, value, wantError string
		handler                            http.HandlerFunc
	}{
		{"firmware", "/firmware/update", "device", "invalid", "PCI", handleFirmwareUpdate},
		{"partition", "/disks/partition/sda", "label", "invalid", "Unsupported label", handleDiskPartition},
		{"format", "/disks/format/sda1", "fstype", "invalid", "Unsupported filesystem", handleDiskFormat},
		{"image", "/disks/image/sda", "url", "invalid", "url= must be", handleDiskImage},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var body bytes.Buffer
			form := multipart.NewWriter(&body)
			if err := form.WriteField(tc.field, tc.value); err != nil {
				t.Fatal(err)
			}
			if err := form.Close(); err != nil {
				t.Fatal(err)
			}
			req := httptest.NewRequest(http.MethodPost, tc.path, &body)
			req.Header.Set("Content-Type", form.FormDataContentType())
			rec := httptest.NewRecorder()
			tc.handler(rec, req)
			if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), tc.wantError) {
				t.Fatalf("status %d, body %s", rec.Code, rec.Body.String())
			}
		})
	}
}
