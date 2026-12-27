package gui

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const localGUIHeader = "X-ScreenLog-GUI"

// Client communicates with the local ScreenLog daemon over loopback HTTP.
// No browser UI is used and no password is needed to view local activity data.
type Client struct {
	baseURL string
	http    *http.Client
}

func NewClient(bindAddr string) *Client {
	if bindAddr == "" {
		bindAddr = "127.0.0.1:47821"
	}
	if !strings.HasPrefix(bindAddr, "http://") && !strings.HasPrefix(bindAddr, "https://") {
		bindAddr = "http://" + bindAddr
	}
	return &Client{
		baseURL: strings.TrimRight(bindAddr, "/"),
		http:    &http.Client{Timeout: 5 * time.Second},
	}
}

func (c *Client) doGet(path string) (*http.Response, error) {
	req, err := http.NewRequest(http.MethodGet, c.baseURL+path, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set(localGUIHeader, "1")
	return c.http.Do(req)
}

func (c *Client) getJSON(path string, out any) error {
	resp, err := c.doGet(path)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return json.NewDecoder(resp.Body).Decode(out)
}

type DailyItem struct {
	Date           string `json:"date"`
	ActiveSeconds  int64  `json:"active_seconds"`
	IdleSeconds    int64  `json:"idle_seconds"`
	SessionCount   int64  `json:"session_count"`
	BrowserEvents  int64  `json:"browser_events"`
	TopProcess     string `json:"top_process"`
	TamperEventCnt int64  `json:"tamper_events"`
}

type AppItem struct {
	ProcessName     string  `json:"process_name"`
	TotalSeconds    int64   `json:"total_seconds"`
	SessionCount    int64   `json:"session_count"`
	Percentage      float64 `json:"percentage"`
	LastWindowTitle string  `json:"last_window_title"`
}

type DomainItem struct {
	Domain       string `json:"domain"`
	TotalSeconds int64  `json:"total_seconds"`
	VisitCount   int64  `json:"visit_count"`
}

type BrowserItem struct {
	ID          int64  `json:"id"`
	Timestamp   string `json:"timestamp"`
	Browser     string `json:"browser"`
	URL         string `json:"url"`
	Domain      string `json:"domain"`
	PageTitle   string `json:"page_title"`
	IsIncognito bool   `json:"is_incognito"`
	Source      string `json:"source"`
}

type SessionItem struct {
	ID              int64  `json:"id"`
	StartTime       string `json:"start_time"`
	DurationSeconds int64  `json:"duration_seconds"`
	ProcessName     string `json:"process_name"`
	WindowTitle     string `json:"window_title"`
	Domain          string `json:"domain"`
	IsIdle          bool   `json:"is_idle"`
	TrackingSource  string `json:"tracking_source"`
}

type TamperItem struct {
	ID        int64  `json:"id"`
	Timestamp string `json:"timestamp"`
	EventType string `json:"event_type"`
	Severity  string `json:"severity"`
	Details   string `json:"details"`
}

type ExplorerSnapshot struct {
	Online         bool
	Paused         bool
	ServiceMode    bool
	CurrentProcess string
	CurrentTitle   string
	CurrentURL     string
	IsIdle         bool
	ActiveSeconds  int64
	IdleSeconds    int64
	DBSizeBytes    int64
	SessionCount   int64
	BrowserCount   int64
	TamperCount    int64
	Days           []DailyItem
	Apps           []AppItem
	Domains        []DomainItem
	Browser        []BrowserItem
	Sessions       []SessionItem
	Tamper         []TamperItem
	UpdatedAt      time.Time
}

func (c *Client) FetchAll(days int, search string) (*ExplorerSnapshot, error) {
	if days <= 0 {
		days = 7
	}
	var statusResp struct {
		Engine struct {
			Paused         bool   `json:"paused"`
			CurrentProcess string `json:"current_process"`
			CurrentTitle   string `json:"current_title"`
			CurrentURL     string `json:"current_url"`
			IsIdle         bool   `json:"is_idle"`
		} `json:"engine"`
		Stats struct {
			DBSizeBytes  int64 `json:"db_size_bytes"`
			SessionCount int64 `json:"session_count"`
			BrowserCount int64 `json:"browser_count"`
			TamperCount  int64 `json:"tamper_count"`
		} `json:"stats"`
		Config struct {
			ServiceMode bool `json:"service_mode"`
		} `json:"config"`
	}
	if err := c.getJSON("/api/v1/status", &statusResp); err != nil {
		return nil, err
	}

	var dailyResp struct {
		Days []DailyItem `json:"days"`
	}
	_ = c.getJSON(fmt.Sprintf("/api/v1/reports/daily?days=%d", days), &dailyResp)

	var appsResp struct {
		Apps []AppItem `json:"apps"`
	}
	_ = c.getJSON(fmt.Sprintf("/api/v1/reports/apps?days=%d", days), &appsResp)

	var domainsResp struct {
		Domains []DomainItem `json:"domains"`
	}
	_ = c.getJSON(fmt.Sprintf("/api/v1/reports/domains?days=%d", days), &domainsResp)

	var browserResp struct {
		Events []BrowserItem `json:"events"`
	}
	browserQ := fmt.Sprintf("/api/v1/reports/browser?days=%d&limit=300", days)
	if strings.TrimSpace(search) != "" {
		browserQ += "&search=" + url.QueryEscape(strings.TrimSpace(search))
	}
	_ = c.getJSON(browserQ, &browserResp)

	var sessionsResp struct {
		Sessions []SessionItem `json:"sessions"`
	}
	_ = c.getJSON(fmt.Sprintf("/api/v1/reports/sessions?days=%d&limit=300", days), &sessionsResp)

	var tamperResp struct {
		Events []TamperItem `json:"events"`
	}
	_ = c.getJSON("/api/v1/reports/tamper?limit=200", &tamperResp)

	snap := &ExplorerSnapshot{
		Online:         true,
		Paused:         statusResp.Engine.Paused,
		ServiceMode:    statusResp.Config.ServiceMode,
		CurrentProcess: statusResp.Engine.CurrentProcess,
		CurrentTitle:   statusResp.Engine.CurrentTitle,
		CurrentURL:     statusResp.Engine.CurrentURL,
		IsIdle:         statusResp.Engine.IsIdle,
		DBSizeBytes:    statusResp.Stats.DBSizeBytes,
		SessionCount:   statusResp.Stats.SessionCount,
		BrowserCount:   statusResp.Stats.BrowserCount,
		TamperCount:    statusResp.Stats.TamperCount,
		Days:           dailyResp.Days,
		Apps:           appsResp.Apps,
		Domains:        domainsResp.Domains,
		Browser:        browserResp.Events,
		Sessions:       sessionsResp.Sessions,
		Tamper:         tamperResp.Events,
		UpdatedAt:      time.Now(),
	}

	for _, d := range dailyResp.Days {
		snap.ActiveSeconds += d.ActiveSeconds
		snap.IdleSeconds += d.IdleSeconds
	}

	return snap, nil
}

// ExportCSV saves a CSV export directly into the user's Downloads folder (or home folder).
func (c *Client) ExportCSV(kind string, days int) (string, error) {
	if kind == "" {
		kind = "activity"
	}
	if days <= 0 {
		days = 7
	}
	resp, err := c.doGet(fmt.Sprintf("/api/v1/export?format=csv&kind=%s&days=%d", url.QueryEscape(kind), days))
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("export failed (HTTP %d)", resp.StatusCode)
	}

	outDir := filepath.Join(os.Getenv("USERPROFILE"), "Downloads")
	if fi, err := os.Stat(outDir); err != nil || !fi.IsDir() {
		outDir = os.Getenv("USERPROFILE")
		if outDir == "" {
			outDir = "."
		}
	}
	fname := fmt.Sprintf("screenlog-%s-%s.csv", kind, time.Now().Format("20060102-150405"))
	fullPath := filepath.Join(outDir, fname)

	f, err := os.Create(fullPath)
	if err != nil {
		return "", err
	}
	defer f.Close()
	if _, err := io.Copy(f, resp.Body); err != nil {
		return "", err
	}
	return fullPath, nil
}

func FormatDuration(sec int64) string {
	if sec < 0 {
		sec = 0
	}
	h := sec / 3600
	m := (sec % 3600) / 60
	s := sec % 60
	if h > 0 {
		return fmt.Sprintf("%dh %02dm", h, m)
	}
	if m > 0 {
		return fmt.Sprintf("%dm %02ds", m, s)
	}
	return fmt.Sprintf("%ds", s)
}

func FormatBytes(b int64) string {
	if b < 1024 {
		return fmt.Sprintf("%d B", b)
	}
	if b < 1024*1024 {
		return fmt.Sprintf("%.1f KB", float64(b)/1024.0)
	}
	return fmt.Sprintf("%.1f MB", float64(b)/(1024.0*1024.0))
}
