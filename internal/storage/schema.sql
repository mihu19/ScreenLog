-- TimeTracker SQLite Schema (WAL Mode, 30-Day Retention Optimized, Pure Native Desktop)

CREATE TABLE IF NOT EXISTS activity_sessions (
    id                 INTEGER PRIMARY KEY AUTOINCREMENT,
    start_time         TEXT    NOT NULL, -- UTC: YYYY-MM-DD HH:MM:SS (compatible with SQLite datetime())
    end_time           TEXT    NOT NULL, -- UTC: YYYY-MM-DD HH:MM:SS
    duration_seconds   INTEGER NOT NULL DEFAULT 0,
    process_name       TEXT    NOT NULL, -- e.g. chrome.exe, Code.exe, IDLE
    app_name           TEXT    NOT NULL DEFAULT '', -- human-readable name e.g. Google Chrome, Minecraft
    executable_path    TEXT    NOT NULL DEFAULT '',
    window_title       TEXT    NOT NULL DEFAULT '',
    url                TEXT    NOT NULL DEFAULT '',
    domain             TEXT    NOT NULL DEFAULT '',
    is_idle            INTEGER NOT NULL DEFAULT 0, -- 0 = active, 1 = idle
    is_incognito       INTEGER NOT NULL DEFAULT 0, -- 0 = normal, 1 = private/incognito
    tracking_source    TEXT    NOT NULL DEFAULT 'win_hook', -- win_hook, win_poll, uia_native, idle
    monitor_id         TEXT    NOT NULL DEFAULT '',
    is_closed          INTEGER NOT NULL DEFAULT 0  -- 0 = currently active/checkpointed, 1 = finalized
);

CREATE INDEX IF NOT EXISTS idx_activity_start_time
    ON activity_sessions (start_time);

CREATE INDEX IF NOT EXISTS idx_activity_start_idle_proc
    ON activity_sessions (start_time, is_idle, process_name);

CREATE INDEX IF NOT EXISTS idx_activity_domain_start
    ON activity_sessions (domain, start_time)
    WHERE domain != '';

CREATE INDEX IF NOT EXISTS idx_activity_unclosed
    ON activity_sessions (is_closed)
    WHERE is_closed = 0;

CREATE TABLE IF NOT EXISTS browser_events (
    id                 INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp          TEXT    NOT NULL, -- UTC: YYYY-MM-DD HH:MM:SS
    browser            TEXT    NOT NULL, -- chrome, msedge, brave, opera, vivaldi, firefox
    event_type         TEXT    NOT NULL, -- tab_change, url_change
    url                TEXT    NOT NULL DEFAULT '',
    domain             TEXT    NOT NULL DEFAULT '',
    page_title         TEXT    NOT NULL DEFAULT '',
    is_incognito       INTEGER NOT NULL DEFAULT 0,
    source             TEXT    NOT NULL DEFAULT 'uia_native'
);

CREATE INDEX IF NOT EXISTS idx_browser_timestamp
    ON browser_events (timestamp);

CREATE INDEX IF NOT EXISTS idx_browser_domain_ts
    ON browser_events (domain, timestamp);

CREATE INDEX IF NOT EXISTS idx_browser_browser_ts
    ON browser_events (browser, timestamp);

CREATE TABLE IF NOT EXISTS tamper_events (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp  TEXT NOT NULL, -- UTC: YYYY-MM-DD HH:MM:SS
    event_type TEXT NOT NULL, -- WATCHDOG_RESTART, AGENT_KILLED, AUTH_FAILURE, SYSTEM_SLEEP, SYSTEM_RESUME, SESSION_LOCK, UNEXPECTED_SHUTDOWN, SERVICE_STOP_AUTHORIZED
    severity   TEXT NOT NULL DEFAULT 'warning', -- info, warning, critical
    details    TEXT NOT NULL DEFAULT ''
);

CREATE INDEX IF NOT EXISTS idx_tamper_timestamp
    ON tamper_events (timestamp);

CREATE INDEX IF NOT EXISTS idx_tamper_type_ts
    ON tamper_events (event_type, timestamp);

CREATE TABLE IF NOT EXISTS app_meta (
    key        TEXT PRIMARY KEY,
    value      TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
