package gui

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const (
	localGUIHeader   = "X-ScreenLog-GUI"
	sqliteTimeLayout = "2006-01-02 15:04:05"
)

// DisplayTZ is the computer's local timezone for all timestamps displayed in the ScreenLog GUI.
var DisplayTZ = time.Local

// TimezoneLabel returns a compact UTC offset label (e.g. "UTC", "UTC+2", "UTC-5", "UTC+5:30")
// for DisplayTZ at time t.
func TimezoneLabel(t time.Time) string {
	if t.IsZero() {
		t = time.Now()
	}
	_, offset := t.In(DisplayTZ).Zone()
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

// FormatLocalTime converts a stored UTC timestamp string ("2006-01-02 15:04:05") to the computer's local timezone.
func FormatLocalTime(utcStr string) string {
	if utcStr == "" {
		return ""
	}
	t, err := time.ParseInLocation(sqliteTimeLayout, utcStr, time.UTC)
	if err != nil {
		return utcStr
	}
	return t.In(DisplayTZ).Format(sqliteTimeLayout)
}

// Client communicates with the local ScreenLog daemon over loopback HTTP.
// No browser UI is used and no password is needed to view local activity data.
type Client struct {
	baseURL string
	http    *http.Client
}

func NewClient(bindAddr string) *Client {
	bindAddr = strings.TrimSpace(bindAddr)
	bindAddr = strings.TrimPrefix(bindAddr, "http://")
	bindAddr = strings.TrimPrefix(bindAddr, "https://")
	bindAddr = strings.TrimRight(bindAddr, "/")
	if !isLoopbackAddr(bindAddr) {
		bindAddr = "127.0.0.1:47821"
	}
	return &Client{
		baseURL: "http://" + bindAddr,
		http: &http.Client{
			Timeout: 5 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return errors.New("redirects are not allowed on local GUI client")
			},
		},
	}
}

func isLoopbackAddr(addr string) bool {
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return false
	}
	switch strings.ToLower(host) {
	case "127.0.0.1", "localhost", "::1":
		return true
	default:
		return false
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
	return json.NewDecoder(io.LimitReader(resp.Body, 10<<20)).Decode(out)
}

type DailyItem struct {
	Date          string `json:"date"`
	ActiveSeconds int64  `json:"active_seconds"`
	IdleSeconds   int64  `json:"idle_seconds"`
	SessionCount  int64  `json:"session_count"`
	BrowserEvents int64  `json:"browser_events"`
	TopProcess    string `json:"top_process"`
}

type AppItem struct {
	AppName         string  `json:"app_name"`
	ProcessName     string  `json:"process_name"`
	TotalSeconds    int64   `json:"total_seconds"`
	SessionCount    int64   `json:"session_count"`
	Percentage      float64 `json:"percentage"`
	LastWindowTitle string  `json:"last_window_title"`
	LastUsed        string  `json:"last_used"`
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
	AppName         string `json:"app_name"`
	WindowTitle     string `json:"window_title"`
	Domain          string `json:"domain"`
	IsIdle          bool   `json:"is_idle"`
	TrackingSource  string `json:"tracking_source"`
}

type ExplorerSnapshot struct {
	Online         bool
	Paused         bool
	CurrentProcess string
	CurrentApp     string
	CurrentTitle   string
	CurrentURL     string
	IsIdle         bool
	ActiveSeconds  int64
	IdleSeconds    int64
	DBSizeBytes    int64
	SessionCount   int64
	BrowserCount   int64
	Days           []DailyItem
	Apps           []AppItem
	Domains        []DomainItem
	Browser        []BrowserItem
	Sessions       []SessionItem
	UpdatedAt      time.Time
}

func (c *Client) FetchAll(days int, selectedDate string, search string) (*ExplorerSnapshot, error) {
	if days <= 0 {
		days = 7
	}
	rangeQ := fmt.Sprintf("days=%d", days)
	if strings.TrimSpace(selectedDate) != "" {
		d := url.QueryEscape(strings.TrimSpace(selectedDate))
		rangeQ = fmt.Sprintf("from=%s&to=%s", d, d)
	}
	var statusResp struct {
		Engine struct {
			Paused         bool   `json:"paused"`
			CurrentProcess string `json:"current_process"`
			CurrentApp     string `json:"current_app"`
			CurrentTitle   string `json:"current_title"`
			CurrentURL     string `json:"current_url"`
			IsIdle         bool   `json:"is_idle"`
		} `json:"engine"`
		Stats struct {
			DBSizeBytes  int64 `json:"db_size_bytes"`
			SessionCount int64 `json:"session_count"`
			BrowserCount int64 `json:"browser_count"`
		} `json:"stats"`
	}
	if err := c.getJSON("/api/v1/status", &statusResp); err != nil {
		return nil, err
	}

	var dailyResp struct {
		Days []DailyItem `json:"days"`
	}
	_ = c.getJSON("/api/v1/reports/daily?"+rangeQ, &dailyResp)

	var appsResp struct {
		Apps []AppItem `json:"apps"`
	}
	_ = c.getJSON("/api/v1/reports/apps?"+rangeQ, &appsResp)

	var domainsResp struct {
		Domains []DomainItem `json:"domains"`
	}
	_ = c.getJSON("/api/v1/reports/domains?"+rangeQ, &domainsResp)

	var browserResp struct {
		Events []BrowserItem `json:"events"`
	}
	browserQ := "/api/v1/reports/browser?" + rangeQ + "&limit=300"
	if strings.TrimSpace(search) != "" {
		browserQ += "&search=" + url.QueryEscape(strings.TrimSpace(search))
	}
	_ = c.getJSON(browserQ, &browserResp)

	var sessionsResp struct {
		Sessions []SessionItem `json:"sessions"`
	}
	_ = c.getJSON("/api/v1/reports/sessions?"+rangeQ+"&limit=300", &sessionsResp)

	snap := &ExplorerSnapshot{
		Online:         true,
		Paused:         statusResp.Engine.Paused,
		CurrentProcess: statusResp.Engine.CurrentProcess,
		CurrentApp:     statusResp.Engine.CurrentApp,
		CurrentTitle:   statusResp.Engine.CurrentTitle,
		CurrentURL:     statusResp.Engine.CurrentURL,
		IsIdle:         statusResp.Engine.IsIdle,
		DBSizeBytes:    statusResp.Stats.DBSizeBytes,
		SessionCount:   statusResp.Stats.SessionCount,
		BrowserCount:   statusResp.Stats.BrowserCount,
		Days:           dailyResp.Days,
		Apps:           appsResp.Apps,
		Domains:        domainsResp.Domains,
		Browser:        browserResp.Events,
		Sessions:       sessionsResp.Sessions,
		UpdatedAt:      time.Now().In(DisplayTZ),
	}

	for _, d := range dailyResp.Days {
		snap.ActiveSeconds += d.ActiveSeconds
		snap.IdleSeconds += d.IdleSeconds
	}

	return snap, nil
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
		return fmt.Sprintf("%dm %ds", m, s)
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
