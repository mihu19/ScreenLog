package storage

import (
	"bytes"
	"context"
	"database/sql"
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

func TestAppNameGroupingAndLegacyBackfill(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "legacy.db")

	// Simulate a v1.2.x database created before the app_name column existed.
	rawDB, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("open raw sqlite: %v", err)
	}
	now := time.Now().UTC()
	t1 := FormatTime(now.Add(-20 * time.Minute))
	t2 := FormatTime(now.Add(-10 * time.Minute))
	t3 := FormatTime(now.Add(-5 * time.Minute))

	_, err = rawDB.Exec(`
		CREATE TABLE activity_sessions (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			start_time TEXT NOT NULL,
			end_time TEXT NOT NULL,
			duration_seconds INTEGER NOT NULL DEFAULT 0,
			process_name TEXT NOT NULL,
			executable_path TEXT NOT NULL DEFAULT '',
			window_title TEXT NOT NULL DEFAULT '',
			url TEXT NOT NULL DEFAULT '',
			domain TEXT NOT NULL DEFAULT '',
			is_idle INTEGER NOT NULL DEFAULT 0,
			is_incognito INTEGER NOT NULL DEFAULT 0,
			tracking_source TEXT NOT NULL DEFAULT 'win_hook',
			monitor_id TEXT NOT NULL DEFAULT '',
			is_closed INTEGER NOT NULL DEFAULT 0
		);
		INSERT INTO activity_sessions (start_time, end_time, duration_seconds, process_name, window_title, is_closed)
		VALUES
			(?, ?, 600, 'javaw.exe', 'Minecraft 1.21.4 - Multiplayer', 1),
			(?, ?, 200, 'javaw.exe', 'RuneLite - Player', 1),
			(?, ?, 120, 'msedge.exe', 'Zebra Old Page', 1),
			(?, ?, 180, 'msedge.exe', 'Alpha Latest Page', 1);
	`, t1, t2, t2, t3, t1, t2, t2, t3)
	if err != nil {
		_ = rawDB.Close()
		t.Fatalf("seed legacy db: %v", err)
	}
	_ = rawDB.Close()

	// Re-open through Store.Open: should migrate app_name and backfill existing rows.
	st, err := Open(dbPath)
	if err != nil {
		t.Fatalf("Open migrated db failed: %v", err)
	}
	defer st.Close()

	apps, err := st.GetAppUsageTotals(now.Add(-time.Hour), now.Add(time.Minute), 20)
	if err != nil {
		t.Fatalf("GetAppUsageTotals failed: %v", err)
	}
	if len(apps) != 3 {
		t.Fatalf("expected 3 grouped apps (Minecraft, Microsoft Edge, RuneLite), got %d: %+v", len(apps), apps)
	}
	if apps[0].AppName != "Minecraft" || apps[0].TotalSeconds != 600 {
		t.Fatalf("expected top app Minecraft (600s), got %+v", apps[0])
	}
	if apps[1].AppName != "Microsoft Edge" || apps[1].TotalSeconds != 300 || apps[1].LastWindowTitle != "Alpha Latest Page" {
		t.Fatalf("expected second app Microsoft Edge (300s, latest title 'Alpha Latest Page'), got %+v", apps[1])
	}
	if apps[2].AppName != "RuneLite" || apps[2].TotalSeconds != 200 {
		t.Fatalf("expected third app RuneLite (200s), got %+v", apps[2])
	}
}

func TestSecurityURLSanitizationCSVFormulaAndUncappedExport(t *testing.T) {
	// 1. URL sanitization redacts credentials/tokens/fragments while preserving normal URLs.
	got := SanitizeURL("https://user:pass@app.example.com/callback?code=secret123&token=abc&v=normal#access_token=xyz")
	if strings.Contains(got, "user:pass") || strings.Contains(got, "secret123") || strings.Contains(got, "abc") || strings.Contains(got, "access_token") {
		t.Fatalf("SanitizeURL leaked sensitive material: %s", got)
	}
	if !strings.Contains(got, "v=normal") || !strings.Contains(got, "app.example.com/callback") {
		t.Fatalf("SanitizeURL stripped non-sensitive parts: %s", got)
	}

	// 2. Uncapped CSV/JSON export (>550 sessions) & CSV formula injection neutralization.
	dbPath := filepath.Join(t.TempDir(), "export_sec.db")
	st, err := Open(dbPath)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer st.Close()

	now := time.Now().UTC()
	for i := 0; i < 550; i++ {
		title := "Normal Window"
		if i == 0 {
			title = "=CMD|' /C calc'!A0"
		}
		_, err := st.StartSession(ActivitySession{
			StartTime:       FormatTime(now.Add(-time.Duration(i+1) * time.Second)),
			EndTime:         FormatTime(now.Add(-time.Duration(i) * time.Second)),
			DurationSeconds: 1,
			ProcessName:     "Code.exe",
			WindowTitle:     title,
			IsClosed:        true,
		})
		if err != nil {
			t.Fatalf("StartSession %d: %v", i, err)
		}
	}

	var csvBuf bytes.Buffer
	if err := st.ExportCSV(&csvBuf, "activity", now.Add(-time.Hour), now.Add(time.Minute)); err != nil {
		t.Fatalf("ExportCSV: %v", err)
	}
	csvText := csvBuf.String()
	lines := strings.Split(strings.TrimSpace(csvText), "\n")
	// 1 header + 550 rows = 551 lines (proves old 500-row silent truncation is fixed).
	if len(lines) != 551 {
		t.Fatalf("expected 551 CSV lines (header + 550 rows), got %d", len(lines))
	}
	if !strings.Contains(csvText, "'=CMD|") {
		t.Fatalf("expected CSV formula cell to be neutralized with leading quote")
	}

	// 3. Persistent rate-limit state round-trip.
	until := time.Now().Add(30 * time.Second).Truncate(time.Second)
	st.SaveRateLimit(5, until)
	f, u := st.LoadRateLimit()
	if f != 5 || !u.Equal(until) {
		t.Fatalf("LoadRateLimit = (%d, %v), want (5, %v)", f, u, until)
	}
}
