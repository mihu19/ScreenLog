package ipc

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"

	"timetracker/internal/config"
	"timetracker/internal/platform"
	"timetracker/internal/tracker"
)

// Client communicates with the local TimeTracker daemon over 127.0.0.1.
type Client struct {
	baseURL        string
	internalSecret string
	httpClient     *http.Client
}

func NewClient(bindAddr, internalSecret string) *Client {
	if config.ValidateLoopbackBindAddr(bindAddr) != nil {
		bindAddr = config.DefaultBindAddr
	}
	return &Client{
		baseURL:        "http://" + bindAddr,
		internalSecret: internalSecret,
		httpClient: &http.Client{
			Timeout: 5 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return errors.New("redirects are not allowed on local IPC")
			},
		},
	}
}

func (c *Client) Healthy() bool {
	resp, err := c.httpClient.Get(c.baseURL + "/api/v1/health")
	if err != nil {
		return false
	}
	_ = resp.Body.Close()
	return resp.StatusCode == http.StatusOK
}

// IsStopping returns true when the local daemon has signaled an authorized shutdown.
func (c *Client) IsStopping() bool {
	resp, err := c.httpClient.Get(c.baseURL + "/api/v1/health")
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	var body struct {
		Stopping bool `json:"stopping"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4096)).Decode(&body); err != nil {
		return false
	}
	return body.Stopping
}

func (c *Client) SendAgentSnapshot(snap tracker.AgentSnapshot) error {
	return c.postJSON("/api/v1/agent/snapshot", snap, map[string]string{
		"X-TT-Internal-Secret": c.internalSecret,
	})
}

func (c *Client) SendAgentPower(ev platform.PowerEvent) error {
	return c.postJSON("/api/v1/agent/power", ev, map[string]string{
		"X-TT-Internal-Secret": c.internalSecret,
	})
}

func (c *Client) ControlAction(action, masterPassword string) error {
	switch action {
	case "pause", "resume", "stop", "purge":
	default:
		return fmt.Errorf("unknown control action %q", action)
	}
	return c.postJSON("/api/v1/control/"+action, map[string]string{}, map[string]string{
		"X-TT-Master-Password": masterPassword,
	})
}

// RotatePassword asks the running daemon to rotate the Master Password so its in-memory config updates immediately.
func (c *Client) RotatePassword(currentPassword, newPassword string) error {
	return c.postJSON("/api/v1/settings", map[string]string{"new_password": newPassword}, map[string]string{
		"X-TT-Master-Password": currentPassword,
	})
}

func (c *Client) GetStatus(masterPassword string) (map[string]any, error) {
	req, err := http.NewRequest(http.MethodGet, c.baseURL+"/api/v1/status", nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set(LocalGUIHeader, "1")
	if masterPassword != "" {
		req.Header.Set("X-TT-Master-Password", masterPassword)
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return nil, fmt.Errorf("daemon returned %d: %s", resp.StatusCode, string(b))
	}
	var out map[string]any
	if err := json.NewDecoder(io.LimitReader(resp.Body, 2<<20)).Decode(&out); err != nil {
		return nil, err
	}
	return out, nil
}

func (c *Client) postJSON(path string, payload any, headers map[string]string) error {
	b, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	req, err := http.NewRequest(http.MethodPost, c.baseURL+path, bytes.NewReader(b))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	for k, v := range headers {
		if v != "" {
			req.Header.Set(k, v)
		}
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return fmt.Errorf("HTTP %d: %s", resp.StatusCode, string(body))
	}
	return nil
}
