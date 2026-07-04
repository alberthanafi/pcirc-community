-- Copyright (c) 2026 Hanafi Mohd Radi. All rights reserved.
-- PCIRC - Property & Configuration Inventory Resource Center

CREATE TABLE IF NOT EXISTS asset_timeline (
    id INTEGER PRIMARY KEY,
    asset_id INTEGER NOT NULL REFERENCES assets(id),
    event_type VARCHAR(80) NOT NULL,
    title VARCHAR(200) NOT NULL,
    description TEXT,
    reference_no VARCHAR(80),
    user_id INTEGER REFERENCES users(id),
    created_at DATETIME
);
CREATE TABLE IF NOT EXISTS notifications (
    id INTEGER PRIMARY KEY,
    user_id INTEGER REFERENCES users(id),
    category VARCHAR(80),
    title VARCHAR(200) NOT NULL,
    message TEXT,
    priority VARCHAR(40),
    is_read BOOLEAN NOT NULL DEFAULT 0,
    is_archived BOOLEAN NOT NULL DEFAULT 0,
    link_url VARCHAR(500),
    created_at DATETIME
);
CREATE TABLE IF NOT EXISTS notification_settings (
    id INTEGER PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES users(id),
    category VARCHAR(80) NOT NULL,
    in_app BOOLEAN NOT NULL DEFAULT 1,
    telegram BOOLEAN NOT NULL DEFAULT 0,
    email BOOLEAN NOT NULL DEFAULT 0,
    created_at DATETIME
);
CREATE TABLE IF NOT EXISTS saved_searches (
    id INTEGER PRIMARY KEY,
    user_id INTEGER REFERENCES users(id),
    name VARCHAR(120) NOT NULL,
    query TEXT,
    filters_json TEXT,
    created_at DATETIME
);
CREATE TABLE IF NOT EXISTS report_exports (
    id INTEGER PRIMARY KEY,
    user_id INTEGER REFERENCES users(id),
    report_type VARCHAR(80) NOT NULL,
    export_format VARCHAR(20) NOT NULL,
    filters_json TEXT,
    created_at DATETIME
);
