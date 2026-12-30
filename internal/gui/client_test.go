package gui

import (
	"testing"
	"time"
)

func TestLocalTimezoneFormatting(t *testing.T) {
	if DisplayTZ != time.Local {
		t.Fatalf("expected DisplayTZ to default to time.Local, got %v", DisplayTZ)
	}

	orig := DisplayTZ
	defer func() { DisplayTZ = orig }()

	cases := []struct {
		name      string
		zone      *time.Location
		wantLabel string
		utcIn     string
		wantOut   string
	}{
		{"UTC", time.UTC, "UTC", "2026-06-15 10:00:00", "2026-06-15 10:00:00"},
		{"UTC+2", time.FixedZone("EET", 2*3600), "UTC+2", "2026-06-15 22:30:00", "2026-06-16 00:30:00"},
		{"UTC-5", time.FixedZone("EST", -5*3600), "UTC-5", "2026-06-15 02:15:00", "2026-06-14 21:15:00"},
		{"UTC+5:30", time.FixedZone("IST", 5*3600+30*60), "UTC+5:30", "2026-06-15 19:00:00", "2026-06-16 00:30:00"},
	}

	ref := time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)
	for _, tc := range cases {
		DisplayTZ = tc.zone
		if got := TimezoneLabel(ref); got != tc.wantLabel {
			t.Errorf("%s: TimezoneLabel() = %q, want %q", tc.name, got, tc.wantLabel)
		}
		if got := FormatLocalTime(tc.utcIn); got != tc.wantOut {
			t.Errorf("%s: FormatLocalTime(%q) = %q, want %q", tc.name, tc.utcIn, got, tc.wantOut)
		}
	}
}
