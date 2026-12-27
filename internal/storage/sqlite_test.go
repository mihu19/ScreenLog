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
