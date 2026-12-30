package storage

import (
	"context"
	"database/sql"
	_ "embed"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	_ "modernc.org/sqlite"

	"timetracker/internal/platform"
)

//go:embed schema.sql
var schemaSQL string

// SQLiteTimeFormat is UTC YYYY-MM-DD HH:MM:SS, directly comparable with SQLite datetime('now', '-30 days').
const SQLiteTimeFormat = "2006-01-02 15:04:05"

// DisplayZone is the computer's local timezone used for all user-facing dates and timestamps.
var DisplayZone = time.Local

func FormatTime(t time.Time) string {
	return t.UTC().Format(SQLiteTimeFormat)
}

// DisplayZoneLabel returns a compact UTC offset label (e.g. "UTC", "UTC+2", "UTC-5", "UTC+5:30")
// for DisplayZone at time t.
func DisplayZoneLabel(t time.Time) string {
	if t.IsZero() {
		t = time.Now()
	}
	_, offset := t.In(DisplayZone).Zone()
	if offset == 0 {
		return "UTC"
	}
	sign := "+"
	if offset < 0 {
		sign = "-"
		offset = -offset
	}
	hours := offset / 3600
	mins := (offset % 3600) / 60
	if mins == 0 {
		return fmt.Sprintf("UTC%s%d", sign, hours)
	}
	return fmt.Sprintf("UTC%s%d:%02d", sign, hours, mins)
}

// FormatDisplayTime converts a stored UTC SQLite timestamp into the computer's local timezone.
func FormatDisplayTime(utcStr string) string {
	if utcStr == "" {
		return ""
	}
	t, err := time.ParseInLocation(SQLiteTimeFormat, utcStr, time.UTC)
	if err != nil {
		return utcStr
	}
	return t.In(DisplayZone).Format(SQLiteTimeFormat)
}

// ExtractDomain extracts a normalized hostname from a URL string.
func ExtractDomain(rawURL string) string {
	rawURL = strings.TrimSpace(rawURL)
	if rawURL == "" {
		return ""
	}
	if !strings.Contains(rawURL, "://") {
		if strings.HasPrefix(rawURL, "about:") || strings.HasPrefix(rawURL, "chrome:") || strings.HasPrefix(rawURL, "edge:") || strings.HasPrefix(rawURL, "file:") {
			return strings.SplitN(rawURL, ":", 2)[0]
		}
		rawURL = "https://" + rawURL
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return ""
	}
	host := strings.ToLower(u.Hostname())
	host = strings.TrimPrefix(host, "www.")
	return host
}

var sensitiveQueryParamSubstrings = []string{
	"token", "secret", "password", "passwd", "pwd", "apikey", "api_key",
	"auth", "session", "sid", "sig", "signature", "jwt", "oauth", "credential",
	"reset", "key", "nonce", "state", "code",
}

func isSensitiveQueryParam(name string) bool {
	lower := strings.ToLower(strings.TrimSpace(name))
	if lower == "" {
		return false
	}
	for _, s := range sensitiveQueryParamSubstrings {
		if lower == s || strings.Contains(lower, s) {
			// Avoid false positives on harmless video/search/encoding params.
			if lower == "v" || lower == "q" || lower == "query" || lower == "search" || lower == "lang" || lower == "tab" || lower == "page" || lower == "sort" || lower == "filter" || lower == "keycode" || lower == "zipcode" || lower == "country_code" {
				return false
			}
			return true
		}
	}
	return false
}

// SanitizeURL strips embedded credentials (user:pass@), URL fragments (#...), and redacts
// sensitive query parameter values (tokens, OAuth codes, passwords, API keys) while preserving
// normal browsing URLs and domains intact.
func SanitizeURL(rawURL string) string {
	rawURL = strings.TrimSpace(rawURL)
	if rawURL == "" {
		return ""
	}
	if !strings.Contains(rawURL, "://") {
		return rawURL
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return rawURL
	}
	if u.User != nil {
		u.User = nil
	}
	u.Fragment = ""
	if u.RawQuery != "" {
		q := u.Query()
		changed := false
		for k := range q {
			if isSensitiveQueryParam(k) {
				q.Set(k, "REDACTED")
				changed = true
			}
		}
		if changed {
			u.RawQuery = q.Encode()
		}
	}
	return u.String()
}

// sanitizeCSVCell neutralizes spreadsheet formula injection (CWE-1236) on CSV export.
func sanitizeCSVCell(val string) string {
	trimmed := strings.TrimLeft(val, " ")
	if trimmed == "" {
		return val
	}
	switch trimmed[0] {
	case '=', '+', '-', '@', '\t', '\r':
		return "'" + val
	}
	return val
}

func escapeLikePattern(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `%`, `\%`)
	s = strings.ReplaceAll(s, `_`, `\_`)
	return s
}

type ActivitySession struct {
	ID              int64  `json:"id"`
	StartTime       string `json:"start_time"`
	EndTime         string `json:"end_time"`
	DurationSeconds int64  `json:"duration_seconds"`
	ProcessName     string `json:"process_name"`
	AppName         string `json:"app_name"`
	ExecutablePath  string `json:"executable_path"`
	WindowTitle     string `json:"window_title"`
	URL             string `json:"url"`
	Domain          string `json:"domain"`
	IsIdle          bool   `json:"is_idle"`
	IsIncognito     bool   `json:"is_incognito"`
	TrackingSource  string `json:"tracking_source"`
	MonitorID       string `json:"monitor_id"`
	IsClosed        bool   `json:"is_closed"`
}

type BrowserEvent struct {
	ID          int64  `json:"id"`
	Timestamp   string `json:"timestamp"`
	Browser     string `json:"browser"`
	EventType   string `json:"event_type"`
	URL         string `json:"url"`
	Domain      string `json:"domain"`
	PageTitle   string `json:"page_title"`
	IsIncognito bool   `json:"is_incognito"`
	Source      string `json:"source"`
}

type TamperEvent struct {
	ID        int64  `json:"id"`
	Timestamp string `json:"timestamp"`
	EventType string `json:"event_type"`
	Severity  string `json:"severity"`
	Details   string `json:"details"`
}

type DailySummary struct {
	Date           string `json:"date"`
	ActiveSeconds  int64  `json:"active_seconds"`
	IdleSeconds    int64  `json:"idle_seconds"`
	SessionCount   int64  `json:"session_count"`
	BrowserEvents  int64  `json:"browser_events"`
	TopProcess     string `json:"top_process"`
	TamperEventCnt int64  `json:"tamper_events"`
}

type AppUsageSummary struct {
	AppName         string  `json:"app_name"`
	ProcessName     string  `json:"process_name"`
	TotalSeconds    int64   `json:"total_seconds"`
	SessionCount    int64   `json:"session_count"`
	Percentage      float64 `json:"percentage"`
	LastWindowTitle string  `json:"last_window_title"`
	LastUsed        string  `json:"last_used"`
}

type DomainUsageSummary struct {
	Domain       string `json:"domain"`
	TotalSeconds int64  `json:"total_seconds"`
	VisitCount   int64  `json:"visit_count"`
}

type PurgeResult struct {
	DeletedSessions int64  `json:"deleted_sessions"`
	DeletedBrowser  int64  `json:"deleted_browser"`
	DeletedTamper   int64  `json:"deleted_tamper"`
	Vacuumed        bool   `json:"vacuumed"`
	RanAt           string `json:"ran_at"`
}

type DBStats struct {
	DBPath       string `json:"db_path"`
	DBSizeBytes  int64  `json:"db_size_bytes"`
	WALSizeBytes int64  `json:"wal_size_bytes"`
	SessionCount int64  `json:"session_count"`
	BrowserCount int64  `json:"browser_count"`
	TamperCount  int64  `json:"tamper_count"`
	OldestRecord string `json:"oldest_record"`
	LastPurgeAt  string `json:"last_purge_at"`
}

type Store struct {
	mu          sync.Mutex
	db          *sql.DB
	dbPath      string
	selfGUIPath string
}

// Open initializes the SQLite database in WAL mode with low-memory pragmas and applies schema.
func Open(dbPath string) (*Store, error) {
	if err := os.MkdirAll(filepath.Dir(dbPath), 0o700); err != nil {
		return nil, fmt.Errorf("create db dir: %w", err)
	}
	// Open plain filesystem path directly (avoids SQLite URI ?/# parameter injection;
	// all PRAGMAs are applied explicitly below on the single connection).
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		return nil, fmt.Errorf("open sqlite: %w", err)
	}
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	db.SetConnMaxLifetime(0)

	pragmas := []string{
		"PRAGMA journal_mode=WAL;",
		"PRAGMA synchronous=NORMAL;",
		"PRAGMA busy_timeout=5000;",
		"PRAGMA foreign_keys=ON;",
		"PRAGMA temp_store=MEMORY;",
		"PRAGMA cache_size=-4000;",
	}
	for _, p := range pragmas {
		if _, err := db.Exec(p); err != nil {
			_ = db.Close()
			return nil, fmt.Errorf("apply pragma %q: %w", p, err)
		}
	}

	if _, err := db.Exec(schemaSQL); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("apply schema: %w", err)
	}

	guiPath := ""
	if exe, err := os.Executable(); err == nil {
		if abs, err2 := filepath.Abs(exe); err2 == nil {
			exe = abs
		}
		guiPath = filepath.Clean(filepath.Join(filepath.Dir(exe), "screenlog-gui.exe"))
	}

	s := &Store{db: db, dbPath: dbPath, selfGUIPath: guiPath}
	if err := s.migrateAppNames(); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("migrate app_name: %w", err)
	}
	_ = s.SetMeta("schema_version", "3")
	return s, nil
}

// SetSelfGUIPath overrides the canonical screenlog-gui.exe path excluded from reports.
func (s *Store) SetSelfGUIPath(path string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if path != "" {
		s.selfGUIPath = filepath.Clean(path)
	}
}

// LoadRateLimit implements auth.RateLimitPersistence using SQLite app_meta.
func (s *Store) LoadRateLimit() (int, time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil {
		return 0, time.Time{}
	}
	var fStr, uStr string
	_ = s.db.QueryRow(`SELECT value FROM app_meta WHERE key = 'auth_failures'`).Scan(&fStr)
	_ = s.db.QueryRow(`SELECT value FROM app_meta WHERE key = 'auth_locked_until'`).Scan(&uStr)
	failures, _ := strconv.Atoi(fStr)
	var lockedUntil time.Time
	if unixSec, err := strconv.ParseInt(uStr, 10, 64); err == nil && unixSec > 0 {
		lockedUntil = time.Unix(unixSec, 0)
	}
	return failures, lockedUntil
}

// SaveRateLimit implements auth.RateLimitPersistence using SQLite app_meta.
func (s *Store) SaveRateLimit(failures int, lockedUntil time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil {
		return
	}
	nowStr := FormatTime(time.Now())
	untilUnix := int64(0)
	if !lockedUntil.IsZero() {
		untilUnix = lockedUntil.Unix()
	}
	_, _ = s.db.Exec(`
		INSERT INTO app_meta (key, value, updated_at) VALUES ('auth_failures', ?, ?)
		ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at`,
		strconv.Itoa(failures), nowStr)
	_, _ = s.db.Exec(`
		INSERT INTO app_meta (key, value, updated_at) VALUES ('auth_locked_until', ?, ?)
		ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at`,
		strconv.FormatInt(untilUnix, 10), nowStr)
}

// migrateAppNames ensures the app_name column and index exist on upgraded databases
// and backfills human-readable names for existing activity rows once.
func (s *Store) migrateAppNames() error {
	s.mu.Lock()
	defer s.mu.Unlock()

	hasCol := false
	rows, err := s.db.Query(`PRAGMA table_info(activity_sessions)`)
	if err != nil {
		return err
	}
	for rows.Next() {
		var cid int
		var name, colType string
		var notNull, pk int
		var dflt sql.NullString
		if err := rows.Scan(&cid, &name, &colType, &notNull, &dflt, &pk); err == nil {
			if strings.EqualFold(name, "app_name") {
				hasCol = true
			}
		}
	}
	_ = rows.Close()

	if !hasCol {
		if _, err := s.db.Exec(`ALTER TABLE activity_sessions ADD COLUMN app_name TEXT NOT NULL DEFAULT ''`); err != nil {
			return err
		}
	}
	if _, err := s.db.Exec(`CREATE INDEX IF NOT EXISTS idx_activity_start_idle_app ON activity_sessions (start_time, is_idle, app_name)`); err != nil {
		return err
	}

	type pendingRow struct {
		id      int64
		appName string
	}
	qRows, err := s.db.Query(`SELECT id, process_name, executable_path, window_title, is_idle FROM activity_sessions WHERE app_name = ''`)
	if err != nil {
		return err
	}
	var updates []pendingRow
	for qRows.Next() {
		var id int64
		var proc, exe, title string
		var isIdle int
		if err := qRows.Scan(&id, &proc, &exe, &title, &isIdle); err != nil {
			_ = qRows.Close()
			return err
		}
		name := "Idle"
		if isIdle == 0 {
			name = platform.ResolveAppName(proc, exe, title)
		}
		if name == "" {
			name = proc
		}
		updates = append(updates, pendingRow{id: id, appName: name})
	}
	_ = qRows.Close()

	if len(updates) == 0 {
		return nil
	}

	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	stmt, err := tx.Prepare(`UPDATE activity_sessions SET app_name = ? WHERE id = ?`)
	if err != nil {
		return err
	}
	defer stmt.Close()

	for _, u := range updates {
		if _, err := stmt.Exec(u.appName, u.id); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (s *Store) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil {
		return nil
	}
	_, _ = s.db.Exec("PRAGMA wal_checkpoint(PASSIVE);")
	err := s.db.Close()
	s.db = nil
	return err
}

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

// RecoverUnclosedSessions seals sessions left open by an unexpected power loss or crash.
func (s *Store) RecoverUnclosedSessions() (int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	res, err := s.db.Exec(`
		UPDATE activity_sessions
		SET is_closed = 1,
		    duration_seconds = CASE
		        WHEN duration_seconds <= 0 THEN MAX(1, CAST((julianday(end_time) - julianday(start_time)) * 86400 AS INTEGER))
		        ELSE duration_seconds
		    END
		WHERE is_closed = 0
	`)
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	if n > 0 {
		_, _ = s.db.Exec(
			`INSERT INTO tamper_events (timestamp, event_type, severity, details) VALUES (?, 'UNEXPECTED_SHUTDOWN', 'warning', ?)`,
			FormatTime(time.Now()),
			fmt.Sprintf("Recovered %d unclosed activity session(s) after unexpected shutdown or power loss", n),
		)
	}
	return n, nil
}

func (s *Store) StartSession(sess ActivitySession) (int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil {
		return 0, sql.ErrConnDone
	}

	if sess.URL != "" {
		sess.URL = SanitizeURL(sess.URL)
	}
	if sess.Domain == "" && sess.URL != "" {
		sess.Domain = ExtractDomain(sess.URL)
	}
	if sess.AppName == "" {
		if sess.IsIdle {
			sess.AppName = "Idle"
		} else {
			sess.AppName = platform.ResolveAppName(sess.ProcessName, sess.ExecutablePath, sess.WindowTitle)
		}
	}
	if sess.EndTime == "" {
		sess.EndTime = sess.StartTime
	}
	res, err := s.db.Exec(`
		INSERT INTO activity_sessions (
			start_time, end_time, duration_seconds, process_name, app_name, executable_path,
			window_title, url, domain, is_idle, is_incognito, tracking_source, monitor_id, is_closed
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		sess.StartTime, sess.EndTime, sess.DurationSeconds, sess.ProcessName, sess.AppName, sess.ExecutablePath,
		sess.WindowTitle, sess.URL, sess.Domain, boolToInt(sess.IsIdle), boolToInt(sess.IsIncognito),
		sess.TrackingSource, sess.MonitorID, boolToInt(sess.IsClosed),
	)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

func (s *Store) UpdateSession(id int64, endTime string, durationSeconds int64, isClosed bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if durationSeconds < 0 {
		durationSeconds = 0
	}
	_, err := s.db.Exec(`
		UPDATE activity_sessions
		SET end_time = ?, duration_seconds = ?, is_closed = ?
		WHERE id = ?`,
		endTime, durationSeconds, boolToInt(isClosed), id,
	)
	return err
}

func (s *Store) InsertBrowserEvent(ev BrowserEvent) (int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil {
		return 0, sql.ErrConnDone
	}

	if ev.Timestamp == "" {
		ev.Timestamp = FormatTime(time.Now())
	}
	if ev.URL != "" {
		ev.URL = SanitizeURL(ev.URL)
	}
	if ev.Domain == "" && ev.URL != "" {
		ev.Domain = ExtractDomain(ev.URL)
	}
	if ev.Source == "" {
		ev.Source = "uia_native"
	}
	res, err := s.db.Exec(`
		INSERT INTO browser_events (
			timestamp, browser, event_type, url, domain, page_title, is_incognito, source
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		ev.Timestamp, ev.Browser, ev.EventType, ev.URL, ev.Domain, ev.PageTitle,
		boolToInt(ev.IsIncognito), ev.Source,
	)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

func (s *Store) LogTamperEvent(eventType, severity, details string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if severity == "" {
		severity = "warning"
	}
	_, err := s.db.Exec(
		`INSERT INTO tamper_events (timestamp, event_type, severity, details) VALUES (?, ?, ?, ?)`,
		FormatTime(time.Now()), eventType, severity, details,
	)
	return err
}

func (s *Store) SetMeta(key, value string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err := s.db.Exec(`
		INSERT INTO app_meta (key, value, updated_at) VALUES (?, ?, ?)
		ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at`,
		key, value, FormatTime(time.Now()),
	)
	return err
}

func (s *Store) GetMeta(key string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var val string
	err := s.db.QueryRow(`SELECT value FROM app_meta WHERE key = ?`, key).Scan(&val)
	if err == sql.ErrNoRows {
		return "", nil
	}
	return val, err
}

// PurgeOldRecords deletes records older than retentionDays (default 30) and runs VACUUM only when free space warrants it.
func (s *Store) PurgeOldRecords(ctx context.Context, retentionDays int) (PurgeResult, error) {
	if retentionDays <= 0 {
		retentionDays = 30
	}
	modifier := fmt.Sprintf("-%d days", retentionDays)

	s.mu.Lock()
	defer s.mu.Unlock()

	res := PurgeResult{RanAt: FormatTime(time.Now())}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return res, err
	}
	defer func() { _ = tx.Rollback() }()

	r1, err := tx.ExecContext(ctx, `DELETE FROM activity_sessions WHERE start_time < datetime('now', ?)`, modifier)
	if err != nil {
		return res, fmt.Errorf("purge activity_sessions: %w", err)
	}
	res.DeletedSessions, _ = r1.RowsAffected()

	r2, err := tx.ExecContext(ctx, `DELETE FROM browser_events WHERE timestamp < datetime('now', ?)`, modifier)
	if err != nil {
		return res, fmt.Errorf("purge browser_events: %w", err)
	}
	res.DeletedBrowser, _ = r2.RowsAffected()

	r3, err := tx.ExecContext(ctx, `DELETE FROM tamper_events WHERE timestamp < datetime('now', ?)`, modifier)
	if err != nil {
		return res, fmt.Errorf("purge tamper_events: %w", err)
	}
	res.DeletedTamper, _ = r3.RowsAffected()

	if err := tx.Commit(); err != nil {
		return res, err
	}

	_, _ = s.db.ExecContext(ctx, `
		INSERT INTO app_meta (key, value, updated_at) VALUES ('last_purge_at', ?, ?)
		ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at`,
		res.RanAt, res.RanAt,
	)

	var pageCount, freelistCount, pageSize int64
	_ = s.db.QueryRowContext(ctx, `PRAGMA page_count;`).Scan(&pageCount)
	_ = s.db.QueryRowContext(ctx, `PRAGMA freelist_count;`).Scan(&freelistCount)
	_ = s.db.QueryRowContext(ctx, `PRAGMA page_size;`).Scan(&pageSize)

	freeBytes := freelistCount * pageSize
	freeRatio := 0.0
	if pageCount > 0 {
		freeRatio = float64(freelistCount) / float64(pageCount)
	}

	if freelistCount > 0 && (freeRatio >= 0.20 || freeBytes >= 5*1024*1024) {
		if _, err := s.db.ExecContext(ctx, `VACUUM;`); err == nil {
			res.Vacuumed = true
			_, _ = s.db.ExecContext(ctx, `
				INSERT INTO app_meta (key, value, updated_at) VALUES ('last_vacuum_at', ?, ?)
				ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at`,
				res.RanAt, res.RanAt,
			)
		}
	}
	_, _ = s.db.ExecContext(ctx, `PRAGMA wal_checkpoint(TRUNCATE);`)
	return res, nil
}

func (s *Store) GetDailySummaries(days int) ([]DailySummary, error) {
	if days <= 0 || days > 30 {
		days = 30
	}

	now := time.Now()
	cutoff := now.UTC().AddDate(0, 0, -days)
	nowLocal := now.In(DisplayZone)
	cutoffLocal := cutoff.In(DisplayZone)

	todayLocal := time.Date(nowLocal.Year(), nowLocal.Month(), nowLocal.Day(), 0, 0, 0, 0, DisplayZone)
	firstDayLocal := time.Date(cutoffLocal.Year(), cutoffLocal.Month(), cutoffLocal.Day(), 0, 0, 0, 0, DisplayZone)

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil {
		return nil, sql.ErrConnDone
	}

	var out []DailySummary
	for cur := todayLocal; !cur.Before(firstDayLocal); cur = cur.AddDate(0, 0, -1) {
		dayStartStr := FormatTime(cur.UTC())
		dayEndStr := FormatTime(cur.AddDate(0, 0, 1).UTC())

		var d DailySummary
		d.Date = cur.Format("2006-01-02")
		err := s.db.QueryRow(`
			SELECT
				COALESCE(SUM(CASE WHEN is_idle = 0 THEN duration_seconds ELSE 0 END), 0),
				COALESCE(SUM(CASE WHEN is_idle = 1 THEN duration_seconds ELSE 0 END), 0),
				COUNT(*)
			FROM activity_sessions
			WHERE start_time >= ? AND start_time < ?
			  AND NOT (LOWER(process_name) = 'screenlog-gui.exe' AND (executable_path = '' OR LOWER(executable_path) = LOWER(?)))`,
			dayStartStr, dayEndStr, s.selfGUIPath,
		).Scan(&d.ActiveSeconds, &d.IdleSeconds, &d.SessionCount)
		if err != nil {
			return nil, err
		}
		if d.SessionCount == 0 {
			continue
		}

		_ = s.db.QueryRow(`
			SELECT COALESCE(NULLIF(app_name, ''), process_name) AS top_app
			FROM activity_sessions
			WHERE start_time >= ? AND start_time < ? AND is_idle = 0
			  AND NOT (LOWER(process_name) = 'screenlog-gui.exe' AND (executable_path = '' OR LOWER(executable_path) = LOWER(?)))
			GROUP BY top_app
			ORDER BY SUM(duration_seconds) DESC
			LIMIT 1`, dayStartStr, dayEndStr, s.selfGUIPath).Scan(&d.TopProcess)

		_ = s.db.QueryRow(`
			SELECT COUNT(*) FROM browser_events WHERE timestamp >= ? AND timestamp < ?`,
			dayStartStr, dayEndStr).Scan(&d.BrowserEvents)

		_ = s.db.QueryRow(`
			SELECT COUNT(*) FROM tamper_events WHERE timestamp >= ? AND timestamp < ?`,
			dayStartStr, dayEndStr).Scan(&d.TamperEventCnt)

		out = append(out, d)
	}
	return out, nil
}

func (s *Store) GetAppUsageTotals(from, to time.Time, limit int) ([]AppUsageSummary, error) {
	if limit <= 0 {
		limit = 50
	} else if limit > 500 {
		limit = 500
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil {
		return nil, sql.ErrConnDone
	}

	rows, err := s.db.Query(`
		WITH filtered AS (
			SELECT
				id,
				COALESCE(NULLIF(app_name, ''), process_name) AS resolved_app,
				process_name,
				window_title,
				duration_seconds,
				COALESCE(NULLIF(end_time, ''), start_time) AS eff_end
			FROM activity_sessions
			WHERE is_idle = 0
			  AND NOT (LOWER(process_name) = 'screenlog-gui.exe' AND (executable_path = '' OR LOWER(executable_path) = LOWER(?)))
			  AND start_time >= ? AND start_time <= ?
		),
		ranked AS (
			SELECT
				resolved_app,
				process_name,
				window_title,
				eff_end,
				ROW_NUMBER() OVER (PARTITION BY resolved_app ORDER BY eff_end DESC, id DESC) AS rn
			FROM filtered
		),
		agg AS (
			SELECT
				resolved_app,
				COALESCE(SUM(duration_seconds), 0) AS total_sec,
				COUNT(*) AS sess_cnt,
				MAX(eff_end) AS last_used
			FROM filtered
			GROUP BY resolved_app
		)
		SELECT
			a.resolved_app,
			COALESCE(r.process_name, a.resolved_app),
			a.total_sec,
			a.sess_cnt,
			COALESCE(r.window_title, ''),
			COALESCE(a.last_used, '')
		FROM agg a
		LEFT JOIN ranked r ON r.resolved_app = a.resolved_app AND r.rn = 1
		ORDER BY a.total_sec DESC
		LIMIT ?`, s.selfGUIPath, FormatTime(from), FormatTime(to), limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var list []AppUsageSummary
	var grandTotal int64
	for rows.Next() {
		var a AppUsageSummary
		if err := rows.Scan(&a.AppName, &a.ProcessName, &a.TotalSeconds, &a.SessionCount, &a.LastWindowTitle, &a.LastUsed); err != nil {
			return nil, err
		}
		grandTotal += a.TotalSeconds
		list = append(list, a)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if grandTotal > 0 {
		for i := range list {
			list[i].Percentage = float64(list[i].TotalSeconds) * 100.0 / float64(grandTotal)
		}
	}
	return list, nil
}

func (s *Store) GetDomainUsageTotals(from, to time.Time, limit int) ([]DomainUsageSummary, error) {
	if limit <= 0 {
		limit = 30
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	rows, err := s.db.Query(`
		SELECT
			domain,
			COALESCE(SUM(duration_seconds), 0) AS total_sec,
			COUNT(*) AS visit_cnt
		FROM activity_sessions
		WHERE is_idle = 0 AND domain != '' AND start_time >= ? AND start_time <= ?
		GROUP BY domain
		ORDER BY total_sec DESC
		LIMIT ?`, FormatTime(from), FormatTime(to), limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []DomainUsageSummary
	for rows.Next() {
		var d DomainUsageSummary
		if err := rows.Scan(&d.Domain, &d.TotalSeconds, &d.VisitCount); err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

func (s *Store) GetBrowserHistory(from, to time.Time, search, browser string, limit, offset int) ([]BrowserEvent, error) {
	if limit <= 0 {
		limit = 200
	} else if limit > 1000 {
		limit = 1000
	}
	if offset < 0 {
		offset = 0
	}
	return s.queryBrowserHistory(from, to, search, browser, limit, offset)
}

func (s *Store) queryBrowserHistory(from, to time.Time, search, browser string, limit, offset int) ([]BrowserEvent, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil {
		return nil, sql.ErrConnDone
	}

	query := `
		SELECT id, timestamp, browser, event_type, url, domain, page_title, is_incognito, source
		FROM browser_events
		WHERE timestamp >= ? AND timestamp <= ?`
	args := []any{FormatTime(from), FormatTime(to)}

	if browser != "" {
		query += ` AND lower(browser) = lower(?)`
		args = append(args, browser)
	}
	if search != "" {
		if r := []rune(search); len(r) > 256 {
			search = string(r[:256])
		}
		like := "%" + escapeLikePattern(search) + "%"
		query += ` AND (url LIKE ? ESCAPE '\' OR page_title LIKE ? ESCAPE '\' OR domain LIKE ? ESCAPE '\')`
		args = append(args, like, like, like)
	}
	query += ` ORDER BY timestamp DESC, id DESC`
	if limit > 0 {
		query += ` LIMIT ? OFFSET ?`
		args = append(args, limit, offset)
	}

	rows, err := s.db.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []BrowserEvent
	for rows.Next() {
		var ev BrowserEvent
		var inc int
		if err := rows.Scan(
			&ev.ID, &ev.Timestamp, &ev.Browser, &ev.EventType, &ev.URL, &ev.Domain, &ev.PageTitle,
			&inc, &ev.Source,
		); err != nil {
			return nil, err
		}
		ev.IsIncognito = inc != 0
		out = append(out, ev)
	}
	return out, rows.Err()
}

func (s *Store) GetActivitySessions(from, to time.Time, limit int) ([]ActivitySession, error) {
	if limit <= 0 {
		limit = 500
	} else if limit > 5000 {
		limit = 5000
	}
	return s.queryActivitySessions(from, to, limit)
}

func (s *Store) queryActivitySessions(from, to time.Time, limit int) ([]ActivitySession, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil {
		return nil, sql.ErrConnDone
	}

	query := `
		SELECT id, start_time, end_time, duration_seconds, process_name, app_name, executable_path,
		       window_title, url, domain, is_idle, is_incognito, tracking_source, monitor_id, is_closed
		FROM activity_sessions
		WHERE NOT (LOWER(process_name) = 'screenlog-gui.exe' AND (executable_path = '' OR LOWER(executable_path) = LOWER(?)))
		  AND start_time >= ? AND start_time <= ?
		ORDER BY start_time DESC, id DESC`
	args := []any{s.selfGUIPath, FormatTime(from), FormatTime(to)}
	if limit > 0 {
		query += ` LIMIT ?`
		args = append(args, limit)
	}

	rows, err := s.db.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []ActivitySession
	for rows.Next() {
		var a ActivitySession
		var idle, inc, closed int
		if err := rows.Scan(
			&a.ID, &a.StartTime, &a.EndTime, &a.DurationSeconds, &a.ProcessName, &a.AppName, &a.ExecutablePath,
			&a.WindowTitle, &a.URL, &a.Domain, &idle, &inc, &a.TrackingSource, &a.MonitorID, &closed,
		); err != nil {
			return nil, err
		}
		a.IsIdle = idle != 0
		a.IsIncognito = inc != 0
		a.IsClosed = closed != 0
		if a.AppName == "" {
			if a.IsIdle {
				a.AppName = "Idle"
			} else {
				a.AppName = platform.ResolveAppName(a.ProcessName, a.ExecutablePath, a.WindowTitle)
			}
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

func (s *Store) GetTamperEvents(limit int) ([]TamperEvent, error) {
	if limit <= 0 {
		limit = 200
	} else if limit > 1000 {
		limit = 1000
	}
	return s.queryTamperEvents(limit)
}

func (s *Store) queryTamperEvents(limit int) ([]TamperEvent, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil {
		return nil, sql.ErrConnDone
	}

	query := `
		SELECT id, timestamp, event_type, severity, details
		FROM tamper_events
		ORDER BY timestamp DESC, id DESC`
	var args []any
	if limit > 0 {
		query += ` LIMIT ?`
		args = append(args, limit)
	}

	rows, err := s.db.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []TamperEvent
	for rows.Next() {
		var e TamperEvent
		if err := rows.Scan(&e.ID, &e.Timestamp, &e.EventType, &e.Severity, &e.Details); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

func (s *Store) GetStats() (DBStats, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	st := DBStats{DBPath: s.dbPath}
	if fi, err := os.Stat(s.dbPath); err == nil {
		st.DBSizeBytes = fi.Size()
	}
	if fi, err := os.Stat(s.dbPath + "-wal"); err == nil {
		st.WALSizeBytes = fi.Size()
	}
	_ = s.db.QueryRow(`SELECT COUNT(*) FROM activity_sessions`).Scan(&st.SessionCount)
	_ = s.db.QueryRow(`SELECT COUNT(*) FROM browser_events`).Scan(&st.BrowserCount)
	_ = s.db.QueryRow(`SELECT COUNT(*) FROM tamper_events`).Scan(&st.TamperCount)
	_ = s.db.QueryRow(`SELECT COALESCE(MIN(start_time), '') FROM activity_sessions`).Scan(&st.OldestRecord)
	_ = s.db.QueryRow(`SELECT COALESCE(value, '') FROM app_meta WHERE key = 'last_purge_at'`).Scan(&st.LastPurgeAt)
	return st, nil
}

func (s *Store) ExportCSV(w io.Writer, kind string, from, to time.Time) error {
	cw := csv.NewWriter(w)
	defer cw.Flush()

	switch kind {
	case "activity", "sessions", "":
		sessions, err := s.queryActivitySessions(from, to, 0)
		if err != nil {
			return err
		}
		if err := cw.Write([]string{
			"id", "start_time", "end_time", "duration_seconds", "process_name", "app_name",
			"executable_path", "window_title", "url", "domain", "is_idle",
			"is_incognito", "tracking_source", "monitor_id",
		}); err != nil {
			return err
		}
		for _, a := range sessions {
			if err := cw.Write([]string{
				strconv.FormatInt(a.ID, 10), a.StartTime, a.EndTime, strconv.FormatInt(a.DurationSeconds, 10),
				sanitizeCSVCell(a.ProcessName), sanitizeCSVCell(a.AppName), sanitizeCSVCell(a.ExecutablePath),
				sanitizeCSVCell(a.WindowTitle), sanitizeCSVCell(a.URL), sanitizeCSVCell(a.Domain),
				strconv.FormatBool(a.IsIdle), strconv.FormatBool(a.IsIncognito),
				sanitizeCSVCell(a.TrackingSource), sanitizeCSVCell(a.MonitorID),
			}); err != nil {
				return err
			}
		}
	case "browser":
		events, err := s.queryBrowserHistory(from, to, "", "", 0, 0)
		if err != nil {
			return err
		}
		if err := cw.Write([]string{
			"id", "timestamp", "browser", "event_type", "url", "domain",
			"page_title", "is_incognito", "source",
		}); err != nil {
			return err
		}
		for _, ev := range events {
			if err := cw.Write([]string{
				strconv.FormatInt(ev.ID, 10), ev.Timestamp, sanitizeCSVCell(ev.Browser), sanitizeCSVCell(ev.EventType),
				sanitizeCSVCell(ev.URL), sanitizeCSVCell(ev.Domain), sanitizeCSVCell(ev.PageTitle),
				strconv.FormatBool(ev.IsIncognito), sanitizeCSVCell(ev.Source),
			}); err != nil {
				return err
			}
		}
	case "tamper":
		events, err := s.queryTamperEvents(0)
		if err != nil {
			return err
		}
		if err := cw.Write([]string{"id", "timestamp", "event_type", "severity", "details"}); err != nil {
			return err
		}
		for _, ev := range events {
			if err := cw.Write([]string{
				strconv.FormatInt(ev.ID, 10), ev.Timestamp, sanitizeCSVCell(ev.EventType),
				sanitizeCSVCell(ev.Severity), sanitizeCSVCell(ev.Details),
			}); err != nil {
				return err
			}
		}
	default:
		return fmt.Errorf("unknown export kind %q (use activity, browser, or tamper)", kind)
	}
	return cw.Error()
}

func (s *Store) ExportJSON(w io.Writer, kind string, from, to time.Time) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	switch kind {
	case "activity", "sessions":
		data, err := s.queryActivitySessions(from, to, 0)
		if err != nil {
			return err
		}
		return enc.Encode(data)
	case "browser":
		data, err := s.queryBrowserHistory(from, to, "", "", 0, 0)
		if err != nil {
			return err
		}
		return enc.Encode(data)
	case "tamper":
		data, err := s.queryTamperEvents(0)
		if err != nil {
			return err
		}
		return enc.Encode(data)
	case "all", "":
		sessions, err := s.queryActivitySessions(from, to, 0)
		if err != nil {
			return err
		}
		browser, err := s.queryBrowserHistory(from, to, "", "", 0, 0)
		if err != nil {
			return err
		}
		tamper, err := s.queryTamperEvents(0)
		if err != nil {
			return err
		}
		daily, err := s.GetDailySummaries(30)
		if err != nil {
			return err
		}
		return enc.Encode(map[string]any{
			"exported_at":       FormatTime(time.Now()),
			"from":              FormatTime(from),
			"to":                FormatTime(to),
			"daily_summaries":   daily,
			"activity_sessions": sessions,
			"browser_events":    browser,
			"tamper_events":     tamper,
		})
	default:
		return fmt.Errorf("unknown export kind %q", kind)
	}
}
