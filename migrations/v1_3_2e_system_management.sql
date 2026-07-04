-- Copyright (c) 2026 Hanafi Mohd Radi. All rights reserved.
-- PCIRC - Property & Configuration Inventory Resource Center

-- PCIRC v1.4.0 Community Edition
-- Adds Superuser-controlled feature flags.

CREATE TABLE IF NOT EXISTS system_features (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    feature_key VARCHAR(80) NOT NULL UNIQUE,
    feature_name VARCHAR(160) NOT NULL,
    feature_group VARCHAR(80) NOT NULL DEFAULT 'General',
    description TEXT DEFAULT '',
    enabled BOOLEAN NOT NULL DEFAULT 1,
    updated_by INTEGER,
    updated_at DATETIME,
    FOREIGN KEY(updated_by) REFERENCES users(id)
);

INSERT OR IGNORE INTO system_features (feature_key, feature_name, feature_group, description, enabled) VALUES
('dashboard', 'Dashboard', 'Core', 'Main overview, KPI cards, warranty status, and operational summary.', 1),
('asset_management', 'Asset Management', 'Operations', 'Product details, sites, zones, network/IPAM, and port inventory.', 1),
('maintenance', 'Maintenance', 'Operations', 'Preventive Maintenance and Corrective Maintenance records.', 1),
('photo_management', 'Photo Management', 'Operations', 'Evidence photo upload, review, storage usage, duplicate checks, and exports.', 1),
('reports', 'Reports', 'Management', 'Community report center and CSV exports.', 1),
('documents', 'Documents', 'Records', 'KEW.PA-3, slides, and document repository functions.', 1),
('notifications', 'Notifications', 'Workflow', 'In-app workflow notifications and notification preferences.', 1),
('import', 'Import CSV', 'Data', 'CSV import for assets, network ranges, and bundled data.', 1),
('advanced_search', 'Advanced Search', 'Data', 'Global search across assets, sites, maintenance, users, and documents.', 1),
('audit_history', 'Audit History', 'Security', 'Tamper-evident audit history and login logs.', 1),
('user_management', 'User Management', 'Security', 'User creation, password reset, role assignment, and account status.', 1),
('data_migration', 'Data Migration', 'Data', 'Backup, migration apply, and data export utilities.', 1),
('telegram_integration', 'Telegram Integration', 'Integration', 'Telegram bot photo intake and external workflow integration placeholder.', 0),
('qr_inventory', 'QR Inventory', 'Integration', 'QR/NFC asset lookup integration placeholder.', 0),
('ai_assistant', 'AI Assistant', 'Integration', 'AI assistant module placeholder for future controlled release.', 0);
