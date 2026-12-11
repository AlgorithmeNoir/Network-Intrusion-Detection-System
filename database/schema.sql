CREATE TABLE IF NOT EXISTS packet_events (
    id INTEGER PRIMARY KEY,
    timestamp TEXT NOT NULL,
    src_ip TEXT,
    dst_ip TEXT,
    protocol TEXT NOT NULL,
    src_port INTEGER,
    dst_port INTEGER,
    packet_length INTEGER
);

CREATE INDEX IF NOT EXISTS idx_packet_events_timestamp
    ON packet_events(timestamp);
CREATE INDEX IF NOT EXISTS idx_packet_events_src_dst
    ON packet_events(src_ip, dst_ip);

CREATE TABLE IF NOT EXISTS traffic_flows (
    id INTEGER PRIMARY KEY,
    flow_key TEXT,
    start_time TEXT NOT NULL,
    end_time TEXT NOT NULL,
    src_ip TEXT NOT NULL,
    dst_ip TEXT NOT NULL,
    protocol TEXT NOT NULL,
    src_port INTEGER,
    dst_port INTEGER,
    packet_count INTEGER NOT NULL,
    byte_count INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_traffic_flows_start_time
    ON traffic_flows(start_time);
CREATE INDEX IF NOT EXISTS idx_traffic_flows_endpoints
    ON traffic_flows(src_ip, dst_ip);

CREATE TABLE IF NOT EXISTS traffic_windows (
    id INTEGER PRIMARY KEY,
    window_start TEXT NOT NULL,
    window_end TEXT NOT NULL,
    total_packets INTEGER NOT NULL,
    total_bytes INTEGER NOT NULL,
    average_packet_size REAL NOT NULL,
    unique_destinations INTEGER NOT NULL,
    unique_ports INTEGER NOT NULL,
    tcp_packet_ratio REAL NOT NULL,
    udp_packet_ratio REAL NOT NULL,
    icmp_packet_count INTEGER NOT NULL,
    connection_count INTEGER NOT NULL,
    mean_flow_duration_seconds REAL NOT NULL,
    max_flow_duration_seconds REAL NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_traffic_windows_start
    ON traffic_windows(window_start);

CREATE TABLE IF NOT EXISTS anomalies (
    id TEXT PRIMARY KEY,
    timestamp TEXT NOT NULL,
    source TEXT NOT NULL,
    anomaly_type TEXT NOT NULL,
    score REAL,
    severity TEXT NOT NULL,
    explanation TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'new'
        CHECK(status IN ('new', 'reviewed', 'resolved')),
    rule_id TEXT,
    window_start TEXT,
    window_end TEXT,
    evidence_json TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_anomalies_timestamp
    ON anomalies(timestamp);
CREATE INDEX IF NOT EXISTS idx_anomalies_status_severity
    ON anomalies(status, severity);

CREATE TABLE IF NOT EXISTS baseline_stats (
    metric_name TEXT NOT NULL,
    scope_key TEXT NOT NULL DEFAULT 'global',
    sample_count INTEGER NOT NULL CHECK(sample_count >= 0),
    mean REAL NOT NULL,
    std_dev REAL NOT NULL CHECK(std_dev >= 0),
    updated_at TEXT NOT NULL,
    PRIMARY KEY (metric_name, scope_key)
);
