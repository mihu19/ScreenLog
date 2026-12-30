package ipc

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"timetracker/internal/auth"
	"timetracker/internal/config"
	"timetracker/internal/platform"
	"timetracker/internal/storage"
	"timetracker/internal/tracker"
	"timetracker/internal/watchdog"
)

const LocalGUIHeader = "X-ScreenLog-GUI"

type Server struct {
	cfgMgr     *config.Manager
	store      *storage.Store
	engine     *tracker.Engine
	limiter    *auth.RateLimiter
	onStop     func()
	stopping   atomic.Bool
	httpServer *http.Server
}

func NewServer(cfgMgr *config.Manager, store *storage.Store, engine *tracker.Engine, onStop func()) *Server {
	s := &Server{
		cfgMgr:  cfgMgr,
		store:   store,
		engine:  engine,
		limiter: auth.NewRateLimiter(),
		onStop:  onStop,
	}
	mux := http.NewServeMux()
	s.registerRoutes(mux)

	s.httpServer = &http.Server{
		Addr:              cfgMgr.Get().BindAddr,
		Handler:           s.securityHeadersMiddleware(mux),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	return s
}

func (s *Server) Start(ctx context.Context) error {
	addr := s.cfgMgr.Get().BindAddr
	host, _, err := net.SplitHostPort(addr)
	if err != nil || (host != "127.0.0.1" && host != "localhost" && host != "::1") {
		addr = config.DefaultBindAddr
		s.httpServer.Addr = addr
	}

	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return fmt.Errorf("listen %s: %w", addr, err)
	}

	go func() {
		<-ctx.Done()
		s.stopping.Store(true)
		shutCtx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
		defer cancel()
		_ = s.httpServer.Shutdown(shutCtx)
	}()

	err = s.httpServer.Serve(ln)
	if err != nil && err != http.ErrServerClosed {
		return err
	}
	return nil
}

func (s *Server) registerRoutes(mux *http.ServeMux) {
	// Health probe (no sensitive data).
	mux.HandleFunc("GET /api/v1/health", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":       true,
			"stopping": s.stopping.Load(),
			"time":     storage.FormatTime(time.Now()),
		})
	})

	// Interactive user-session agent endpoints (protected by internal secret).
	mux.HandleFunc("POST /api/v1/agent/snapshot", s.handleAgentSnapshot)
	mux.HandleFunc("POST /api/v1/agent/power", s.handleAgentPower)

	// Local-only native desktop GUI viewer endpoints (no password needed, loopback + X-ScreenLog-GUI header).
	mux.HandleFunc("GET /api/v1/status", s.requireLocalGUI(s.handleStatus))
	mux.HandleFunc("GET /api/v1/reports/daily", s.requireLocalGUI(s.handleDailyReport))
	mux.HandleFunc("GET /api/v1/reports/apps", s.requireLocalGUI(s.handleAppsReport))
	mux.HandleFunc("GET /api/v1/reports/domains", s.requireLocalGUI(s.handleDomainsReport))
	mux.HandleFunc("GET /api/v1/reports/sessions", s.requireLocalGUI(s.handleSessionsReport))
	mux.HandleFunc("GET /api/v1/reports/browser", s.requireLocalGUI(s.handleBrowserReport))
	mux.HandleFunc("GET /api/v1/reports/tamper", s.requireLocalGUI(s.handleTamperReport))
	mux.HandleFunc("GET /api/v1/export", s.requireLocalGUI(s.handleExport))

	// Master-password-protected tamper-resistant control endpoints.
	mux.HandleFunc("POST /api/v1/control/pause", s.requireMasterAuth(s.handlePause))
	mux.HandleFunc("POST /api/v1/control/resume", s.requireMasterAuth(s.handleResume))
	mux.HandleFunc("POST /api/v1/control/stop", s.requireMasterAuth(s.handleStop))
	mux.HandleFunc("POST /api/v1/control/purge", s.requireMasterAuth(s.handlePurge))
	mux.HandleFunc("POST /api/v1/settings", s.requireMasterAuth(s.handleUpdateSettings))

	// No browser dashboard is served; direct browser visits receive 404.
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte("ScreenLog is a local desktop application. Open it from the Desktop shortcut.\n"))
	})
}

func (s *Server) securityHeadersMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Cache-Control", "no-store")
		next.ServeHTTP(w, r)
	})
}

func isLoopbackRemote(remoteAddr string) bool {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		host = remoteAddr
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// requireLocalGUI allows read-only dashboard access from the local native GUI
// (or local CLI) without a password, while blocking direct web browser navigation.
func (s *Server) requireLocalGUI(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !isLoopbackRemote(r.RemoteAddr) {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "loopback access only"})
			return
		}
		if r.Header.Get(LocalGUIHeader) == "1" {
			next(w, r)
			return
		}
		if pw := r.Header.Get("X-TT-Master-Password"); pw != "" {
			ok, err := s.verifyMasterPassword(pw)
			if err != nil {
				writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": err.Error()})
				return
			}
			if ok {
				next(w, r)
				return
			}
		}
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "local desktop GUI access only"})
	}
}

func (s *Server) verifyMasterPassword(password string) (bool, error) {
	if err := s.limiter.Check(); err != nil {
		return false, err
	}
	cfg := s.cfgMgr.Get()
	ok, err := auth.VerifyPassword(password, cfg.MasterPasswordHash)
	if err != nil {
		return false, err
	}
	if !ok {
		s.limiter.RecordFailure()
		_ = s.store.LogTamperEvent("AUTH_FAILURE", "warning", "Failed master password attempt on local control API")
		return false, nil
	}
	s.limiter.RecordSuccess()
	return true, nil
}

func (s *Server) requireMasterAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !isLoopbackRemote(r.RemoteAddr) {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "loopback access only"})
			return
		}
		if pw := r.Header.Get("X-TT-Master-Password"); pw != "" {
			ok, err := s.verifyMasterPassword(pw)
			if err != nil {
				writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": err.Error()})
				return
			}
			if ok {
				next(w, r)
				return
			}
		}
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "master password authentication required"})
	}
}

func (s *Server) handleAgentSnapshot(w http.ResponseWriter, r *http.Request) {
	if !auth.ConstantTimeTokenEqual(r.Header.Get("X-TT-Internal-Secret"), s.cfgMgr.Get().InternalSecret) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "forbidden"})
		return
	}
	var snap tracker.AgentSnapshot
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 32768)).Decode(&snap); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid snapshot"})
		return
	}
	s.engine.HandleSnapshot(snap)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleAgentPower(w http.ResponseWriter, r *http.Request) {
	if !auth.ConstantTimeTokenEqual(r.Header.Get("X-TT-Internal-Secret"), s.cfgMgr.Get().InternalSecret) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "forbidden"})
		return
	}
	var ev platform.PowerEvent
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192)).Decode(&ev); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid power event"})
		return
	}
	s.engine.HandlePowerEvent(ev)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request) {
	cfg := s.cfgMgr.Get()
	stats, _ := s.store.GetStats()
	writeJSON(w, http.StatusOK, map[string]any{
		"engine": s.engine.Status(),
		"stats":  stats,
		"config": map[string]any{
			"bind_addr":              cfg.BindAddr,
			"poll_interval_ms":       cfg.PollIntervalMs,
			"idle_threshold_seconds": cfg.IdleThresholdSeconds,
			"retention_days":         cfg.RetentionDays,
			"service_mode":           cfg.ServiceMode,
		},
	})
}

func parseTimeRange(r *http.Request, defaultDays int) (time.Time, time.Time, int) {
	days := defaultDays
	if dStr := r.URL.Query().Get("days"); dStr != "" {
		if d, err := strconv.Atoi(dStr); err == nil && d >= 1 && d <= 30 {
			days = d
		}
	}
	now := time.Now().UTC()
	from := now.AddDate(0, 0, -days)
	if fromStr := r.URL.Query().Get("from"); fromStr != "" {
		if t, err := time.ParseInLocation("2006-01-02", fromStr, storage.DisplayZone); err == nil {
			from = t.UTC()
		}
	}
	to := now.Add(time.Minute)
	if toStr := r.URL.Query().Get("to"); toStr != "" {
		if t, err := time.ParseInLocation("2006-01-02", toStr, storage.DisplayZone); err == nil {
			to = t.AddDate(0, 0, 1).Add(-time.Second).UTC()
		}
	}
	return from, to, days
}

func (s *Server) handleDailyReport(w http.ResponseWriter, r *http.Request) {
	fromStr := strings.TrimSpace(r.URL.Query().Get("from"))
	toStr := strings.TrimSpace(r.URL.Query().Get("to"))
	_, _, days := parseTimeRange(r, 30)
	if fromStr != "" || toStr != "" {
		days = 30
	}
	data, err := s.store.GetDailySummaries(days)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	if fromStr != "" || toStr != "" {
		filtered := make([]storage.DailySummary, 0, len(data))
		for _, d := range data {
			if fromStr != "" && d.Date < fromStr {
				continue
			}
			if toStr != "" && d.Date > toStr {
				continue
			}
			filtered = append(filtered, d)
		}
		data = filtered
	}
	writeJSON(w, http.StatusOK, map[string]any{"days": data})
}

func (s *Server) handleAppsReport(w http.ResponseWriter, r *http.Request) {
	from, to, _ := parseTimeRange(r, 7)
	data, err := s.store.GetAppUsageTotals(from, to, 100)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"apps": data})
}

func (s *Server) handleDomainsReport(w http.ResponseWriter, r *http.Request) {
	from, to, _ := parseTimeRange(r, 7)
	data, err := s.store.GetDomainUsageTotals(from, to, 50)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"domains": data})
}

func (s *Server) handleSessionsReport(w http.ResponseWriter, r *http.Request) {
	from, to, _ := parseTimeRange(r, 1)
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	if limit <= 0 || limit > 2000 {
		limit = 300
	}
	data, err := s.store.GetActivitySessions(from, to, limit)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"sessions": data})
}

func (s *Server) handleBrowserReport(w http.ResponseWriter, r *http.Request) {
	from, to, _ := parseTimeRange(r, 7)
	search := strings.TrimSpace(r.URL.Query().Get("search"))
	browser := strings.TrimSpace(r.URL.Query().Get("browser"))
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	offset, _ := strconv.Atoi(r.URL.Query().Get("offset"))
	if limit <= 0 || limit > 1000 {
		limit = 200
	}
	data, err := s.store.GetBrowserHistory(from, to, search, browser, limit, offset)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"events": data})
}

func (s *Server) handleTamperReport(w http.ResponseWriter, r *http.Request) {
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	if limit <= 0 || limit > 500 {
		limit = 200
	}
	data, err := s.store.GetTamperEvents(limit)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"events": data})
}

func (s *Server) handleExport(w http.ResponseWriter, r *http.Request) {
	from, to, _ := parseTimeRange(r, 30)
	format := strings.ToLower(r.URL.Query().Get("format"))
	kind := strings.ToLower(r.URL.Query().Get("kind"))
	if kind == "" {
		kind = "activity"
	}
	stamp := time.Now().UTC().Format("20060102-150405")

	if format == "json" {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="screenlog-%s-%s.json"`, kind, stamp))
		_ = s.store.ExportJSON(w, kind, from, to)
		return
	}
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="screenlog-%s-%s.csv"`, kind, stamp))
	_ = s.store.ExportCSV(w, kind, from, to)
}

func (s *Server) verifyBodyPassword(w http.ResponseWriter, r *http.Request) (map[string]any, bool) {
	var body map[string]any
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192)).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json"})
		return nil, false
	}
	pw, _ := body["password"].(string)
	if pw == "" {
		pw = r.Header.Get("X-TT-Master-Password")
	}
	ok, err := s.verifyMasterPassword(pw)
	if err != nil {
		writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": err.Error()})
		return nil, false
	}
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "master password verification failed"})
		return nil, false
	}
	return body, true
}

func (s *Server) handlePause(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.verifyBodyPassword(w, r); !ok {
		return
	}
	s.engine.Pause()
	writeJSON(w, http.StatusOK, map[string]any{"paused": true})
}

func (s *Server) handleResume(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.verifyBodyPassword(w, r); !ok {
		return
	}
	s.engine.Resume()
	writeJSON(w, http.StatusOK, map[string]any{"paused": false})
}

func (s *Server) handleStop(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.verifyBodyPassword(w, r); !ok {
		return
	}
	s.stopping.Store(true)
	cfg := s.cfgMgr.Get()
	_ = watchdog.WriteShutdownAuth(cfg.DataDir, cfg.InternalSecret, "authorized_stop")
	_ = s.store.LogTamperEvent("SERVICE_STOP_AUTHORIZED", "info", "Authorized shutdown initiated with master password")
	writeJSON(w, http.StatusOK, map[string]any{"stopping": true})
	if s.onStop != nil {
		go func() {
			time.Sleep(300 * time.Millisecond)
			s.onStop()
		}()
	}
}

func (s *Server) handlePurge(w http.ResponseWriter, r *http.Request) {
	cfg := s.cfgMgr.Get()
	res, err := s.store.PurgeOldRecords(r.Context(), cfg.RetentionDays)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleUpdateSettings(w http.ResponseWriter, r *http.Request) {
	body, ok := s.verifyBodyPassword(w, r)
	if !ok {
		return
	}

	err := s.cfgMgr.Update(func(c *config.Config) error {
		if v, ok := body["idle_threshold_seconds"].(float64); ok && v >= 30 && v <= 3600 {
			c.IdleThresholdSeconds = int(v)
		}
		if v, ok := body["poll_interval_ms"].(float64); ok && v >= 500 && v <= 5000 {
			c.PollIntervalMs = int(v)
		}
		if newPW, ok := body["new_password"].(string); ok && newPW != "" {
			h, err := auth.HashPassword(newPW)
			if err != nil {
				return err
			}
			c.MasterPasswordHash = h
		}
		return nil
	})
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if _, changedPW := body["new_password"]; changedPW {
		_ = s.store.LogTamperEvent("PASSWORD_CHANGED", "info", "Master password rotated via authenticated settings update")
	}
	writeJSON(w, http.StatusOK, map[string]any{"updated": true})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
