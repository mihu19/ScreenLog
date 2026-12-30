package storage

import (
	"bytes"
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestStoreLifecycleAnd30DayPurge(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "activity.db")
	st, err := Open(dbPath)
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}
	defer st.Close()

	now := time.Now().UTC()
	oldTime := now.AddDate(0, 0, -35)
	recentTime := now.Add(-2 * time.Hour)

	_, err = st.StartSession(ActivitySession{
		StartTime:       FormatTime(oldTime),
		EndTime:         FormatTime(oldTime.Add(10 * time.Minute)),
		DurationSeconds: 600,
		ProcessName:     "oldapp.exe",
		WindowTitle:     "Old Window",
		TrackingSource:  "win_hook",
		IsClosed:        true,
	})
	if err != nil {
		t.Fatalf("insert old session: %v", err)
	}

	recentID, err := st.StartSession(ActivitySession{
		StartTime:       FormatTime(recentTime),
		EndTime:         FormatTime(recentTime),
		DurationSeconds: 0,
		ProcessName:     "chrome.exe",
		WindowTitle:     "GitHub",
		URL:             "https://github.com/golang/go",
		TrackingSource:  "uia_native",
		IsClosed:        false,
	})
	if err != nil {
		t.Fatalf("insert recent session: %v", err)
	}

	recovered, err := st.RecoverUnclosedSessions()
	if err != nil {
		t.Fatalf("recover failed: %v", err)
	}
	if recovered != 1 {
		t.Fatalf("expected 1 recovered session, got %d", recovered)
	}

	if err := st.UpdateSession(recentID, FormatTime(recentTime.Add(300*time.Second)), 300, true); err != nil {
		t.Fatalf("UpdateSession failed: %v", err)
	}

	_, _ = st.InsertBrowserEvent(BrowserEvent{
		Timestamp: FormatTime(oldTime),
		Browser:   "chrome",
		EventType: "tab_change",
		URL:       "https://expired.example.com",
		PageTitle: "Expired",
		Source:    "uia_native",
	})
	_, _ = st.InsertBrowserEvent(BrowserEvent{
		Timestamp: FormatTime(recentTime),
		Browser:   "chrome",
		EventType: "tab_change",
		URL:       "https://github.com/golang/go",
		PageTitle: "Go Repo",
		Source:    "uia_native",
	})

	res, err := st.PurgeOldRecords(context.Background(), 30)
	if err != nil {
		t.Fatalf("PurgeOldRecords failed: %v", err)
	}
	if res.DeletedSessions != 1 || res.DeletedBrowser != 1 {
		t.Fatalf("expected 1 deleted session & 1 deleted browser event, got %+v", res)
	}

	stats, err := st.GetStats()
	if err != nil {
		t.Fatalf("GetStats failed: %v", err)
	}
	if stats.SessionCount != 1 || stats.BrowserCount != 1 {
		t.Fatalf("unexpected remaining counts: %+v", stats)
	}

	var csvBuf bytes.Buffer
	if err := st.ExportCSV(&csvBuf, "activity", now.AddDate(0, 0, -30), now.Add(time.Hour)); err != nil {
		t.Fatalf("ExportCSV failed: %v", err)
	}
	if !strings.Contains(csvBuf.String(), "chrome.exe") || strings.Contains(csvBuf.String(), "oldapp.exe") {
		t.Fatalf("unexpected CSV output: %s", csvBuf.String())
	}
}

func TestDisplayZoneAndDailySummaryBoundaries(t *testing.T) {
	if DisplayZone != time.Local {
		t.Fatalf("expected DisplayZone to default to time.Local, got %v", DisplayZone)
	}

	origZone := DisplayZone
	defer func() { DisplayZone = origZone }()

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
		DisplayZone = tc.zone
		if got := DisplayZoneLabel(ref); got != tc.wantLabel {
			t.Errorf("%s: DisplayZoneLabel() = %q, want %q", tc.name, got, tc.wantLabel)
		}
		if got := FormatDisplayTime(tc.utcIn); got != tc.wantOut {
			t.Errorf("%s: FormatDisplayTime(%q) = %q, want %q", tc.name, tc.utcIn, got, tc.wantOut)
		}
	}

	// Verify GetDailySummaries groups sessions by DisplayZone local calendar day.
	dbPath := filepath.Join(t.TempDir(), "tz_activity.db")
	st, err := Open(dbPath)
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}
	defer st.Close()

	// Pick a timestamp at 23:30 UTC yesterday:
	// In UTC+2 this is 01:30 on today's UTC date; in UTC-5 this is 18:30 on yesterday's UTC date.
	nowUTC := time.Now().UTC()
	boundary := time.Date(nowUTC.Year(), nowUTC.Month(), nowUTC.Day(), 0, 0, 0, 0, time.UTC).Add(-30 * time.Minute)

	_, err = st.StartSession(ActivitySession{
		StartTime:       FormatTime(boundary),
		EndTime:         FormatTime(boundary.Add(10 * time.Minute)),
		DurationSeconds: 600,
		ProcessName:     "Code.exe",
		WindowTitle:     "main.go",
		TrackingSource:  "win_hook",
		IsClosed:        true,
	})
	if err != nil {
		t.Fatalf("StartSession failed: %v", err)
	}

	plusTwo := time.FixedZone("PLUS2", 2*3600)
	DisplayZone = plusTwo
	summariesPlus, err := st.GetDailySummaries(7)
	if err != nil {
		t.Fatalf("GetDailySummaries(UTC+2) failed: %v", err)
	}
	wantDatePlus := boundary.In(plusTwo).Format("2006-01-02")
	if len(summariesPlus) != 1 || summariesPlus[0].Date != wantDatePlus || summariesPlus[0].ActiveSeconds != 600 {
		t.Fatalf("UTC+2 summaries = %+v, want 1 row for %s with 600s", summariesPlus, wantDatePlus)
	}

	minusFive := time.FixedZone("MINUS5", -5*3600)
	DisplayZone = minusFive
	summariesMinus, err := st.GetDailySummaries(7)
	if err != nil {
		t.Fatalf("GetDailySummaries(UTC-5) failed: %v", err)
	}
	wantDateMinus := boundary.In(minusFive).Format("2006-01-02")
	if len(summariesMinus) != 1 || summariesMinus[0].Date != wantDateMinus || summariesMinus[0].ActiveSeconds != 600 {
		t.Fatalf("UTC-5 summaries = %+v, want 1 row for %s with 600s", summariesMinus, wantDateMinus)
	}
	if wantDatePlus == wantDateMinus {
		t.Fatalf("expected different local dates for UTC+2 and UTC-5 around UTC midnight")
	}
}
