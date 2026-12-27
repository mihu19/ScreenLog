package gui

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/cookiejar"
	"strings"
	"time"
)

// Client communicates with the local ScreenLog daemon over loopback HTTP.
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
	jar, _ := cookiejar.New(nil)
	return &Client{
		baseURL: strings.TrimRight(bindAddr, "/"),
		http: &http.Client{
			Timeout: 4 * time.Second,
			Jar:     jar,
		},
	}
}

func (c *Client) BaseURL() string {
	return c.baseURL
}

func (c *Client) Health() bool {
	resp, err := c.http.Get(c.baseURL + "/api/v1/health")
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	return resp.StatusCode == http.StatusOK
}

func (c *Client) Login(password string) error {
	payload, _ := json.Marshal(map[string]string{"password": password})
	resp, err := c.http.Post(c.baseURL+"/api/v1/auth/login", "application/json", bytes.NewReader(payload))
	if err != nil {
		return errors.New("cannot reach ScreenLog daemon (is it running?)")
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusOK {
		return nil
	}
	var errResp struct {
		Error string `json:"error"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&errResp)
	if errResp.Error != "" {
		return errors.New(errResp.Error)
	}
	return fmt.Errorf("login failed (HTTP %d)", resp.StatusCode)
}

func (c *Client) Logout() {
	resp, err := c.http.Post(c.baseURL+"/api/v1/auth/logout", "application/json", nil)
	if err == nil {
		resp.Body.Close()
	}
}

func (c *Client) SetPaused(pause bool) error {
	ep := "/api/v1/control/resume"
	if pause {
		ep = "/api/v1/control/pause"
	}
	resp, err := c.http.Post(c.baseURL+ep, "application/json", nil)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusUnauthorized {
		return ErrUnauthorized
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("request failed (HTTP %d)", resp.StatusCode)
	}
	return nil
}

var ErrUnauthorized = errors.New("session expired")

type AppItem struct {
	ProcessName  string  `json:"process_name"`
	TotalSeconds int64   `json:"total_seconds"`
	Percentage   float64 `json:"percentage"`
}

type DomainItem struct {
	Domain       string `json:"domain"`
	TotalSeconds int64  `json:"total_seconds"`
	VisitCount   int64  `json:"visit_count"`
}

type DashboardSnapshot struct {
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
	TopApps        []AppItem
	TopDomains     []DomainItem
	UpdatedAt      time.Time
}

func (c *Client) getJSON(path string, out any) error {
	resp, err := c.http.Get(c.baseURL + path)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusUnauthorized {
		return ErrUnauthorized
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return json.NewDecoder(resp.Body).Decode(out)
}

func (c *Client) FetchDashboard() (*DashboardSnapshot, error) {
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
		Days []struct {
			Date          string `json:"date"`
			ActiveSeconds int64  `json:"active_seconds"`
			IdleSeconds   int64  `json:"idle_seconds"`
		} `json:"days"`
	}
	_ = c.getJSON("/api/v1/reports/daily?days=1", &dailyResp)

	var appsResp struct {
		Apps []AppItem `json:"apps"`
	}
	_ = c.getJSON("/api/v1/reports/apps?days=1", &appsResp)

	var domainsResp struct {
		Domains []DomainItem `json:"domains"`
	}
	_ = c.getJSON("/api/v1/reports/domains?days=1", &domainsResp)

	snap := &DashboardSnapshot{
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
		UpdatedAt:      time.Now(),
	}

	for _, d := range dailyResp.Days {
		snap.ActiveSeconds += d.ActiveSeconds
		snap.IdleSeconds += d.IdleSeconds
	}
	if len(appsResp.Apps) > 5 {
		snap.TopApps = appsResp.Apps[:5]
	} else {
		snap.TopApps = appsResp.Apps
	}
	if len(domainsResp.Domains) > 4 {
		snap.TopDomains = domainsResp.Domains[:4]
	} else {
		snap.TopDomains = domainsResp.Domains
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
		return fmt.Sprintf("%dh %dm", h, m)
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
