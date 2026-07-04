# Copyright (c) 2026 Hanafi Mohd Radi. All rights reserved.
# PCIRC - Property & Configuration Inventory Resource Center

import csv
import hashlib
import json
import os
import re
import shutil
import zipfile
from datetime import date, datetime, timedelta
from functools import wraps
from pathlib import Path

from dotenv import load_dotenv
from flask import Flask, abort, flash, redirect, render_template, request, url_for, send_from_directory, send_file, session, Response
from flask_login import LoginManager, UserMixin, current_user, login_required, login_user, logout_user
from flask_sqlalchemy import SQLAlchemy
from sqlalchemy import and_, func, or_, event, text
from sqlalchemy.engine import Engine
from werkzeug.security import check_password_hash, generate_password_hash
from werkzeug.utils import secure_filename

load_dotenv()

db = SQLAlchemy()

@event.listens_for(Engine, "connect")
def set_sqlite_pragma(dbapi_connection, connection_record):
    cursor = dbapi_connection.cursor()
    cursor.execute("PRAGMA foreign_keys=ON")
    cursor.close()

login_manager = LoginManager()
login_manager.login_view = "login"

APP_VERSION = Path(__file__).with_name('VERSION').read_text(encoding='utf-8').strip() if Path(__file__).with_name('VERSION').exists() else 'v1.4.0 Community Edition'

CATEGORIES = ["Aggregator", "DRMS", "Firewall", "iFilter", "INET", "Inverter", "IP KVM", "KVM", "Mobile Investigation", "Other", "Printer", "Rackmount Server", "Storage", "Switch", "TAP", "UPS", "Video Wall Server"]

def get_asset_categories():
    """Return asset categories for dropdowns, including defaults and categories already stored in the database."""
    default_categories = set(CATEGORIES)
    try:
        database_categories = {
            row[0]
            for row in db.session.query(Asset.category)
            .filter(Asset.category.isnot(None), Asset.category != "")
            .distinct()
            .all()
        }
    except Exception:
        database_categories = set()
    return sorted(default_categories | database_categories, key=lambda value: value.lower())
PRIORITIES = ["Low", "Normal", "High", "Critical"]
STATUSES = ["Active", "Spare", "Faulty", "Replaced", "Deleted"]
# UI-selectable roles. SUPERUSER is a protected built-in role and is intentionally not shown as an option.
ROLES = ["ADMIN", "TECHNICIAN", "VIEWER"]
ADMIN_ROLES = {"SUPERUSER", "ADMIN"}
PROTECTED_SUPERUSER_USERNAME = "superuser"
PROTECTED_SUPERUSER_ROLE = "SUPERUSER"

SYSTEM_FEATURE_DEFAULTS = [
    ("dashboard", "Dashboard", "Core", "Main overview, KPI cards, warranty status, and operational summary.", True),
    ("asset_management", "Asset Management", "Operations", "Product details, sites, zones, network/IPAM, and port inventory.", True),
    ("maintenance", "Maintenance", "Operations", "Preventive Maintenance and Corrective Maintenance records.", True),
    ("photo_management", "Photo Management", "Operations", "Evidence photo upload, review, storage usage, duplicate checks, and exports.", True),
    ("reports", "Reports", "Management", "Community report center and CSV exports.", True),
    ("documents", "Documents", "Records", "KEW.PA-3, slides, and document repository functions.", True),
    ("notifications", "Notifications", "Workflow", "In-app workflow notifications and notification preferences.", True),
    ("import", "Import CSV", "Data", "CSV import for assets, network ranges, and bundled data.", True),
    ("advanced_search", "Advanced Search", "Data", "Global search across assets, sites, maintenance, users, and documents.", True),
    ("audit_history", "Audit History", "Security", "Tamper-evident audit history and login logs.", True),
    ("user_management", "User Management", "Security", "User creation, password reset, role assignment, and account status.", True),
    ("data_migration", "Data Migration", "Data", "Backup, migration apply, and data export utilities.", True),
    ("telegram_integration", "Telegram Integration", "Integration", "Telegram bot photo intake and external workflow integration placeholder.", False),
    ("qr_inventory", "QR Inventory", "Integration", "QR/NFC asset lookup integration placeholder.", False),
    ("ai_assistant", "AI Assistant", "Integration", "AI assistant module placeholder for future controlled release.", False),
]

FEATURE_ENDPOINTS = {
    "asset_management": {"assets", "asset_new", "asset_create", "asset_detail", "asset_edit", "asset_delete", "sites", "network", "ports", "asset_timeline"},
    "maintenance": {"maintenance", "maintenance_new"},
    "photo_management": {"photo_management", "photo_gallery", "photo_review_queue", "photo_missing_photos", "photo_duplicate_photos", "photo_storage_usage", "photo_review", "photo_delete", "photo_report_export"},
    "reports": {"reports", "report_export"},
    "documents": {"kewpa_documents", "documents", "document_new", "uploaded_file"},
    "notifications": {"notifications", "notifications_mark_all_read", "notification_read", "notification_archive"},
    "import": {"import_page", "import_assets", "import_network_ranges", "import_bundled"},
    "advanced_search": {"global_search"},
    "audit_history": {"audit", "login_logs"},
    "user_management": {"users", "user_update", "user_reset_password", "user_toggle"},
    "data_migration": {"migration", "migration_backup", "migration_apply", "migration_export"},
}

class User(UserMixin, db.Model):
    __tablename__ = "users"
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False)
    password_hash = db.Column(db.String(255), nullable=False)
    role = db.Column(db.String(20), nullable=False, default="VIEWER")
    status = db.Column(db.String(20), nullable=False, default="ACTIVE")
    password_expired = db.Column(db.Boolean, nullable=False, default=True)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)


class SystemFeature(db.Model):
    """Store Superuser-controlled feature flags for PCIRC modules."""
    __tablename__ = "system_features"
    id = db.Column(db.Integer, primary_key=True)
    feature_key = db.Column(db.String(80), unique=True, nullable=False)
    feature_name = db.Column(db.String(160), nullable=False)
    feature_group = db.Column(db.String(80), default="General", nullable=False)
    description = db.Column(db.Text, default="")
    enabled = db.Column(db.Boolean, default=True, nullable=False)
    updated_by = db.Column(db.Integer, db.ForeignKey("users.id"))
    updater = db.relationship("User", foreign_keys=[updated_by])
    updated_at = db.Column(db.DateTime, default=datetime.utcnow)


def normalize_role(role):
    """Normalize legacy and submitted role names into the PCIRC Community Edition role set."""
    value = (role or "VIEWER").strip().upper()
    legacy_map = {"ICT": "TECHNICIAN", "VIEWER": "VIEWER", "ADMIN": "ADMIN", "SUPERUSER": "SUPERUSER"}
    return legacy_map.get(value, "VIEWER")

def is_superuser_account(user):
    """Return True for the protected built-in Superuser account that cannot be disabled or downgraded."""
    return bool(user and user.username.lower() == PROTECTED_SUPERUSER_USERNAME)

def is_admin_user(user):
    """Return True when the current user can perform user-administration actions."""
    return bool(user and normalize_role(user.role) in ADMIN_ROLES)


def is_feature_enabled(feature_key):
    """Return True when a feature flag is enabled or not yet stored in the database."""
    try:
        feature = SystemFeature.query.filter_by(feature_key=feature_key).first()
        return True if feature is None else bool(feature.enabled)
    except Exception:
        return True


def ensure_system_features():
    """Create or refresh default PCIRC feature records without overwriting existing states."""
    for key, name, group, description, default_enabled in SYSTEM_FEATURE_DEFAULTS:
        feature = SystemFeature.query.filter_by(feature_key=key).first()
        if feature:
            feature.feature_name = name
            feature.feature_group = group
            feature.description = description
        else:
            db.session.add(SystemFeature(
                feature_key=key,
                feature_name=name,
                feature_group=group,
                description=description,
                enabled=default_enabled,
            ))
    db.session.commit()


def feature_key_for_endpoint(endpoint):
    """Resolve a Flask endpoint name to its controlling feature key."""
    for feature_key, endpoints in FEATURE_ENDPOINTS.items():
        if endpoint in endpoints:
            return feature_key
    return None


def group_features(features):
    """Group feature records by feature group for the System Management page."""
    grouped = {}
    for feature in features:
        grouped.setdefault(feature.feature_group or "General", []).append(feature)
    return grouped


def ensure_enterprise_schema():
    """Apply lightweight SQLite schema upgrades required by PCIRC Community Edition releases."""
    engine = db.session.get_bind()
    if not engine or engine.dialect.name != "sqlite":
        return
    rows = db.session.execute(text("PRAGMA table_info(users)")).fetchall()
    columns = {row[1] for row in rows}
    if "password_expired" not in columns:
        db.session.execute(text("ALTER TABLE users ADD COLUMN password_expired BOOLEAN NOT NULL DEFAULT 1"))
        db.session.commit()


def password_policy_error(password):
    """Return a validation error message when a password fails the enterprise complexity policy."""
    password = password or ""
    if len(password) < 8:
        return "Password must be at least 8 characters."
    if not any(ch.isupper() for ch in password):
        return "Password must include at least one uppercase letter."
    if not any(ch.islower() for ch in password):
        return "Password must include at least one lowercase letter."
    if not any(ch.isdigit() for ch in password):
        return "Password must include at least one number."
    if not any(not ch.isalnum() for ch in password):
        return "Password must include at least one special character."
    return None

class Zone(db.Model):
    __tablename__ = "zones"
    id = db.Column(db.Integer, primary_key=True)
    zone_name = db.Column(db.String(120), unique=True, nullable=False)
    sites = db.relationship("Site", backref="zone", lazy=True)

class Site(db.Model):
    __tablename__ = "sites"
    id = db.Column(db.Integer, primary_key=True)
    zone_id = db.Column(db.Integer, db.ForeignKey("zones.id"), nullable=False)
    site_code = db.Column(db.String(40), unique=True, nullable=False)
    site_name = db.Column(db.String(160), unique=True, nullable=False)
    node_name = db.Column(db.String(160))
    vlan = db.Column(db.String(80))
    management_subnet = db.Column(db.String(80))

class Asset(db.Model):
    __tablename__ = "assets"
    id = db.Column(db.Integer, primary_key=True)
    site_id = db.Column(db.Integer, db.ForeignKey("sites.id"))
    site = db.relationship("Site", backref="assets")
    category = db.Column(db.String(80))
    product_name = db.Column(db.String(200))
    brand = db.Column(db.String(120))
    model = db.Column(db.String(120))
    serial_number = db.Column(db.String(160))
    bit_number = db.Column(db.String(160))
    reg_no = db.Column(db.String(160))
    hostname = db.Column(db.String(160))
    os = db.Column(db.String(120))
    os_version = db.Column(db.String(120))
    device_role = db.Column(db.String(160))
    quantity = db.Column(db.Integer, default=1)
    warranty_vendor = db.Column(db.String(160))
    warranty_start = db.Column(db.Date)
    warranty_end = db.Column(db.Date)
    license_start = db.Column(db.Date)
    license_end = db.Column(db.Date)
    priority = db.Column(db.String(40), default="Normal")
    product_replace = db.Column(db.String(10), default="NO")
    accs_replace = db.Column(db.String(10), default="NO")
    status = db.Column(db.String(40), default="Active")
    delete_reason = db.Column(db.Text)
    deleted_at = db.Column(db.DateTime)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

class AssetNetwork(db.Model):
    __tablename__ = "asset_network"
    id = db.Column(db.Integer, primary_key=True)
    asset_id = db.Column(db.Integer, db.ForeignKey("assets.id"), nullable=False)
    asset = db.relationship("Asset", backref="network")
    ip_address = db.Column(db.String(80))
    access_method = db.Column(db.String(80))
    access_port = db.Column(db.String(40))
    purpose = db.Column(db.String(160))
    vlan = db.Column(db.String(80))

class NetworkRange(db.Model):
    __tablename__ = "network_ranges"
    id = db.Column(db.Integer, primary_key=True)
    site_id = db.Column(db.Integer, db.ForeignKey("sites.id"), nullable=False)
    site = db.relationship("Site", backref="network_ranges")
    range_start = db.Column(db.String(80))
    range_end = db.Column(db.String(80))
    purpose = db.Column(db.String(160))

class AssetPort(db.Model):
    __tablename__ = "asset_ports"
    id = db.Column(db.Integer, primary_key=True)
    asset_id = db.Column(db.Integer, db.ForeignKey("assets.id"), nullable=False)
    asset = db.relationship("Asset", backref="ports")
    port_name = db.Column(db.String(80))
    port_type = db.Column(db.String(80))
    speed = db.Column(db.String(80))
    admin_status = db.Column(db.String(80))
    link_status = db.Column(db.String(80))
    description = db.Column(db.Text)


class KewpaDocument(db.Model):
    __tablename__ = "kewpa_documents"
    id = db.Column(db.Integer, primary_key=True)
    asset_id = db.Column(db.Integer, db.ForeignKey("assets.id"))
    asset = db.relationship("Asset", backref="kewpa_documents")
    site_id = db.Column(db.Integer, db.ForeignKey("sites.id"))
    site = db.relationship("Site")
    category = db.Column(db.String(80))
    serial_number = db.Column(db.String(160))
    document_type = db.Column(db.String(80), default="KEW.PA-3")
    original_filename = db.Column(db.String(255))
    relative_path = db.Column(db.String(500))
    match_status = db.Column(db.String(40), default="UNMATCHED")
    source_folder = db.Column(db.String(160))
    created_at = db.Column(db.DateTime, default=datetime.utcnow)


class MaintenanceRecord(db.Model):
    __tablename__ = "maintenance_records"
    id = db.Column(db.Integer, primary_key=True)
    record_type = db.Column(db.String(10), nullable=False)  # CM or PM
    reference_no = db.Column(db.String(80), unique=True, nullable=False)
    asset_id = db.Column(db.Integer, db.ForeignKey("assets.id"))
    asset = db.relationship("Asset", backref="maintenance_records")
    site_id = db.Column(db.Integer, db.ForeignKey("sites.id"))
    site = db.relationship("Site")
    date_reported = db.Column(db.Date, default=date.today)
    date_completed = db.Column(db.Date)
    issue = db.Column(db.Text)
    root_cause = db.Column(db.Text)
    action_taken = db.Column(db.Text)
    replacement_part = db.Column(db.String(200))
    technician = db.Column(db.String(160))
    physical_condition = db.Column(db.String(80))
    cleaning_status = db.Column(db.String(80))
    inventory_status = db.Column(db.String(80))
    warranty_status = db.Column(db.String(80))
    network_status = db.Column(db.String(80))
    status = db.Column(db.String(40), default="Open")
    remarks = db.Column(db.Text)
    before_photo = db.Column(db.String(500))
    after_photo = db.Column(db.String(500))
    document_path = db.Column(db.String(500))
    created_by = db.Column(db.Integer, db.ForeignKey("users.id"))
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

class DocumentRecord(db.Model):
    __tablename__ = "document_records"
    id = db.Column(db.Integer, primary_key=True)
    title = db.Column(db.String(255), nullable=False)
    category = db.Column(db.String(80), nullable=False)
    subcategory = db.Column(db.String(120))
    year = db.Column(db.Integer)
    site_id = db.Column(db.Integer, db.ForeignKey("sites.id"))
    site = db.relationship("Site")
    asset_id = db.Column(db.Integer, db.ForeignKey("assets.id"))
    asset = db.relationship("Asset", backref="documents")
    original_filename = db.Column(db.String(255))
    stored_filename = db.Column(db.String(255))
    relative_path = db.Column(db.String(500))
    version = db.Column(db.String(40), default="1.0")
    uploaded_by = db.Column(db.Integer, db.ForeignKey("users.id"))
    uploaded_at = db.Column(db.DateTime, default=datetime.utcnow)
    remarks = db.Column(db.Text)


class PhotoRecord(db.Model):
    """Store inspection and maintenance evidence photos for Photo Management."""
    __tablename__ = "photo_records"
    id = db.Column(db.Integer, primary_key=True)
    asset_id = db.Column(db.Integer, db.ForeignKey("assets.id"))
    asset = db.relationship("Asset", backref="photos")
    maintenance_id = db.Column(db.Integer, db.ForeignKey("maintenance_records.id"))
    maintenance = db.relationship("MaintenanceRecord", backref="photos")
    uploaded_by = db.Column(db.Integer, db.ForeignKey("users.id"))
    uploader = db.relationship("User", foreign_keys=[uploaded_by])
    reviewed_by = db.Column(db.Integer, db.ForeignKey("users.id"))
    reviewer = db.relationship("User", foreign_keys=[reviewed_by])
    original_filename = db.Column(db.String(255), nullable=False)
    stored_filename = db.Column(db.String(255), nullable=False)
    relative_path = db.Column(db.String(500), nullable=False)
    photo_type = db.Column(db.String(120), default="General")
    status = db.Column(db.String(40), default="Pending Review")
    review_comment = db.Column(db.Text)
    sha256 = db.Column(db.String(64))
    file_size = db.Column(db.Integer, default=0)
    resolution = db.Column(db.String(80))
    duplicate_of_id = db.Column(db.Integer)
    source = db.Column(db.String(80), default="Web Upload")
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    reviewed_at = db.Column(db.DateTime)

class AuditLog(db.Model):
    __tablename__ = "audit_logs"
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"))
    user = db.relationship("User")
    action = db.Column(db.String(80))
    entity = db.Column(db.String(80))
    entity_id = db.Column(db.String(80))
    field_name = db.Column(db.String(120))
    old_value = db.Column(db.Text)
    new_value = db.Column(db.Text)
    previous_hash = db.Column(db.String(64), default="")
    record_hash = db.Column(db.String(64), default="")
    created_at = db.Column(db.DateTime, default=datetime.utcnow)



class AssetTimeline(db.Model):
    """Store the enterprise lifecycle history for every asset."""
    __tablename__ = "asset_timeline"
    id = db.Column(db.Integer, primary_key=True)
    asset_id = db.Column(db.Integer, db.ForeignKey("assets.id"), nullable=False)
    asset = db.relationship("Asset", backref="timeline_events")
    event_type = db.Column(db.String(80), nullable=False)
    title = db.Column(db.String(200), nullable=False)
    description = db.Column(db.Text)
    reference_no = db.Column(db.String(80))
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"))
    user = db.relationship("User")
    created_at = db.Column(db.DateTime, default=datetime.utcnow)


class Notification(db.Model):
    """Store in-app workflow notifications for users."""
    __tablename__ = "notifications"
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"))
    user = db.relationship("User")
    category = db.Column(db.String(80), default="General")
    title = db.Column(db.String(200), nullable=False)
    message = db.Column(db.Text)
    priority = db.Column(db.String(40), default="Normal")
    is_read = db.Column(db.Boolean, default=False, nullable=False)
    is_archived = db.Column(db.Boolean, default=False, nullable=False)
    link_url = db.Column(db.String(500))
    created_at = db.Column(db.DateTime, default=datetime.utcnow)


class NotificationSetting(db.Model):
    """Store a user's preferred channels for each notification category."""
    __tablename__ = "notification_settings"
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False)
    category = db.Column(db.String(80), nullable=False)
    in_app = db.Column(db.Boolean, default=True, nullable=False)
    telegram = db.Column(db.Boolean, default=False, nullable=False)
    email = db.Column(db.Boolean, default=False, nullable=False)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)


class SavedSearch(db.Model):
    """Keep named advanced-search filters for repeated operational searches."""
    __tablename__ = "saved_searches"
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"))
    name = db.Column(db.String(120), nullable=False)
    query = db.Column(db.Text)
    filters_json = db.Column(db.Text)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)


class ReportExport(db.Model):
    """Record report exports for security and management audit trails."""
    __tablename__ = "report_exports"
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"))
    user = db.relationship("User")
    report_type = db.Column(db.String(80), nullable=False)
    export_format = db.Column(db.String(20), nullable=False)
    filters_json = db.Column(db.Text)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

class LoginLog(db.Model):
    __tablename__ = "login_logs"
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"))
    username = db.Column(db.String(80))
    ip_address = db.Column(db.String(80))
    success = db.Column(db.Boolean, default=True)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

def parse_date(value):
    if not value:
        return None
    try:
        return datetime.strptime(str(value), "%Y-%m-%d").date()
    except ValueError:
        return None

def safe_int(value, default=1):
    try:
        return int(value or default)
    except ValueError:
        return default



def normalize_text(value):
    text = " ".join(str(value or "").replace("/", " ").replace("-", " ").split()).upper()
    return text.replace("BHARU", "BAHRU")

def find_site_from_row(row):
    """Resolve site from site_id/site_code/site_name/location text used by extracted architecture CSVs."""
    if row.get("site_id"):
        try:
            site = Site.query.get(int(row.get("site_id")))
            if site:
                return site
        except (TypeError, ValueError):
            pass
    for key in ["site_code", "code"]:
        if row.get(key):
            site = Site.query.filter(func.upper(Site.site_code) == str(row.get(key)).strip().upper()).first()
            if site:
                return site
    raw_name = row.get("site_name") or row.get("location") or row.get("site") or ""
    if raw_name:
        exact = Site.query.filter(func.upper(Site.site_name) == raw_name.strip().upper()).first()
        if exact:
            return exact
        target = normalize_text(raw_name).replace("TM ", "", 1)
        for site in Site.query.all():
            site_norm = normalize_text(site.site_name).replace("TM ", "", 1)
            if target == site_norm or target in site_norm or site_norm in target:
                return site
    return None

def clean_category(value):
    value = (value or "").strip()
    mapping = {
        "IFILTER": "iFilter", "IP KVM": "IP KVM", "INET/SERVER": "INET",
        "SERVER": "INET", "TAP": "TAP", "DRMS": "DRMS", "SWITCH": "Switch",
        "FIREWALL": "Firewall", "AGGREGATOR": "Aggregator", "STORAGE": "Storage",
    }
    return mapping.get(value.upper(), value or "Unknown")



SITE_CODE_MAP = {
    "CBJ": "TM Cyberjaya", "CYBERJAYA": "TM Cyberjaya",
    "KJ": "TM Kelana Jaya", "KELANA": "TM Kelana Jaya",
    "KLANG": "TM Klang", "BANGI": "TM Bangi", "BATU": "TM Batu",
    "BTR": "TM Bandar Tun Razak", "BRF": "TM Brickfields", "BRICKFIELDS": "TM Brickfields",
    "RC": "TM Jalan Raja Chulan", "PUTRAJAYA": "TM Putrajaya", "WM": "TM Wangsa Maju",
    "AS": "TM Alor Setar", "IPOH": "TM Ipoh", "KOMTAR": "TM Komtar", "SBJ": "TM Seberang Jaya",
    "KUANTAN": "TM Kuantan", "KT": "TM Kuala Terengganu", "KUALA TERENGGANU": "TM Kuala Terengganu",
    "JB": "TM Johor Bahru", "JOHOR": "TM Johor Bahru", "KLUANG": "TM Kluang", "MELAKA": "TM Melaka",
    "KUCHING": "TM Kuching", "PENAMPANG": "TM Penampang", "SLCK": "SLCK (Pulapol)",
}

KEWPA_CATEGORY_MAP = {
    "aggregator": "Aggregator", "drms": "DRMS", "firewall": "Firewall", "ifilter": "iFilter",
    "inet": "INET", "ipkvm": "IP KVM", "switch": "Switch", "tap": "TAP",
    "storage": "Storage", "inverter": "Inverter", "KVM": "KVM", "RACKMOUNT": "Rackmount Server",
    "alat2 lain di slck": "Other", "mi": "Mobile Investigation",
}

def infer_site_from_filename(name):
    text = normalize_text(name)
    # Longer/more specific codes first to avoid false positives.
    for code in sorted(SITE_CODE_MAP, key=len, reverse=True):
        if f" {code} " in f" {text} " or text.startswith(code + " ") or text.endswith(" " + code):
            site_name = SITE_CODE_MAP[code]
            site = Site.query.filter(func.upper(Site.site_name) == site_name.upper()).first()
            if site:
                return site
    return None

def infer_serial_from_filename(name, known_serials=None):
    base = Path(name).stem
    # Prefer exact known serials anywhere in filename.
    upper_base = base.upper()
    if known_serials:
        for serial in sorted(known_serials, key=len, reverse=True):
            if serial and serial.upper() in upper_base:
                return serial
    tokens = [t.strip(" ,._()[]") for t in base.replace("-", " ").split()]
    patterns = [
        r"FTA\d+", r"GSAA\d+", r"TPO\d+", r"AT\s*TAP\d+", r"A1[A-Z0-9]\d?[-A-Z0-9]+",
        r"FOC[A-Z0-9]+", r"FDO[A-Z0-9]+", r"[A-Z0-9]{2,}W0924", r"\d+[A-Z]{2}Q?9M2",
        r"[A-Z0-9]{5,}ZL2", r"\d{12,}", r"D0[A-Z0-9]+", r"D[0-9A-Z]{3,}", r"SGH[A-Z0-9]+",
        r"[A-Z0-9]{6,}",
    ]
    joined = base.replace("AT-Tap", "ATTAP").replace("AT TAP", "ATTAP")
    for pattern in patterns:
        m = re.search(pattern, joined, flags=re.I)
        if m:
            return m.group(0).replace("ATTAP", "AT-Tap")
    return tokens[-1] if tokens else ""


def import_extracted_assets_csv(path):
    imported = skipped = duplicates = missing_site = 0
    with Path(path).open(newline="", encoding="utf-8-sig") as fh:
        for row in csv.DictReader(fh):
            site = find_site_from_row(row)
            if not site:
                skipped += 1; missing_site += 1; continue
            serial = (row.get("serial_number") or row.get("serial") or "").strip()
            bit = (row.get("bit_number") or row.get("bit") or "").strip()
            ip = (row.get("ip_address") or row.get("ip") or "").strip()
            if serial and Asset.query.filter_by(serial_number=serial).first():
                skipped += 1; duplicates += 1; continue
            category = clean_category(row.get("category"))
            asset = Asset(
                site_id=site.id, category=category, product_name=row.get("product_name") or category,
                serial_number=serial, bit_number=bit, hostname=row.get("hostname") or "",
                quantity=safe_int(row.get("quantity"), 1), warranty_vendor=row.get("warranty_vendor") or "",
                warranty_start=parse_date(row.get("warranty_start") or row.get("start_date")) or date.today(),
                warranty_end=parse_date(row.get("warranty_end") or row.get("end_date")),
                license_start=parse_date(row.get("license_start")), license_end=parse_date(row.get("license_end") or row.get("license_end_date")),
                priority=row.get("priority") or "Low", product_replace=row.get("product_replace") or "NO",
                accs_replace=row.get("accs_replace") or "NO", status=row.get("status") or "Active",
            )
            db.session.add(asset); db.session.flush()
            if ip:
                db.session.add(AssetNetwork(asset_id=asset.id, ip_address=ip, purpose="Management", vlan=row.get("vlan") or ""))
            imported += 1
    return {"imported": imported, "skipped": skipped, "duplicates": duplicates, "missing_site": missing_site}

def import_network_ranges_csv(path):
    imported = skipped = duplicates = missing_site = 0
    with Path(path).open(newline="", encoding="utf-8-sig") as fh:
        for row in csv.DictReader(fh):
            site = find_site_from_row(row)
            if not site:
                skipped += 1; missing_site += 1; continue
            start = row.get("start_ip") or row.get("range_start") or row.get("start")
            end = row.get("end_ip") or row.get("range_end") or row.get("end")
            purpose = row.get("description") or row.get("purpose") or ""
            exists = NetworkRange.query.filter_by(site_id=site.id, range_start=start, range_end=end, purpose=purpose).first()
            if exists:
                skipped += 1; duplicates += 1; continue
            db.session.add(NetworkRange(site_id=site.id, range_start=start, range_end=end, purpose=purpose)); imported += 1
    return {"imported": imported, "skipped": skipped, "duplicates": duplicates, "missing_site": missing_site}


def sqlite_database_path():
    """Return the active SQLite DB path when PCIRC is using SQLite."""
    uri = str(db.engine.url)
    if not uri.startswith("sqlite"):
        return None
    database = db.engine.url.database
    if not database:
        return None
    path = Path(database)
    if not path.is_absolute():
        path = Path.cwd() / path
    return path


def build_migration_status():
    db_path = sqlite_database_path()
    backup_dir = Path("migrations") / "backups"
    backups = []
    if backup_dir.exists():
        backups = sorted(backup_dir.glob("*.db"), key=lambda x: x.stat().st_mtime, reverse=True)[:10]
    return {
        "database_path": str(db_path) if db_path else "Non-SQLite database",
        "database_exists": bool(db_path and db_path.exists()),
        "database_size_mb": round(db_path.stat().st_size / (1024 * 1024), 2) if db_path and db_path.exists() else 0,
        "asset_count": Asset.query.count(),
        "site_count": Site.query.count(),
        "zone_count": Zone.query.count(),
        "network_range_count": NetworkRange.query.count(),
        "user_count": User.query.count(),
        "backup_count": len(backups),
        "backups": [{"name": b.name, "size_mb": round(b.stat().st_size / (1024 * 1024), 2), "modified": datetime.fromtimestamp(b.stat().st_mtime)} for b in backups],
    }


def create_database_backup():
    db_path = sqlite_database_path()
    if not db_path or not db_path.exists():
        raise FileNotFoundError("SQLite database file was not found")
    backup_dir = Path("migrations") / "backups"
    backup_dir.mkdir(parents=True, exist_ok=True)
    stamp = datetime.utcnow().strftime("%Y%m%d_%H%M%S")
    backup_path = backup_dir / f"pcirc_backup_{stamp}.db"
    shutil.copy2(db_path, backup_path)
    return backup_path


def write_rows_to_csv(zip_handle, filename, fieldnames, rows):
    import io
    buffer = io.StringIO()
    writer = csv.DictWriter(buffer, fieldnames=fieldnames, extrasaction="ignore")
    writer.writeheader()
    for row in rows:
        writer.writerow(row)
    zip_handle.writestr(filename, buffer.getvalue().encode("utf-8-sig"))


def build_data_migration_package():
    export_dir = Path("migrations") / "exports"
    export_dir.mkdir(parents=True, exist_ok=True)
    stamp = datetime.utcnow().strftime("%Y%m%d_%H%M%S")
    zip_path = export_dir / f"pcirc_data_migration_{stamp}.zip"
    with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        write_rows_to_csv(zf, "zones.csv", ["id", "zone_name"], [
            {"id": z.id, "zone_name": z.zone_name} for z in Zone.query.order_by(Zone.id).all()
        ])
        write_rows_to_csv(zf, "sites.csv", ["id", "zone_name", "site_code", "site_name", "node_name", "vlan", "management_subnet"], [
            {"id": s.id, "zone_name": s.zone.zone_name if s.zone else "", "site_code": s.site_code, "site_name": s.site_name, "node_name": s.node_name, "vlan": s.vlan, "management_subnet": s.management_subnet}
            for s in Site.query.order_by(Site.id).all()
        ])
        write_rows_to_csv(zf, "assets.csv", ["id", "site_name", "category", "product_name", "brand", "model", "serial_number", "bit_number", "reg_no", "hostname", "os", "os_version", "device_role", "quantity", "warranty_vendor", "warranty_start", "warranty_end", "license_start", "license_end", "priority", "product_replace", "accs_replace", "status"], [
            {"id": a.id, "site_name": a.site.site_name if a.site else "", "category": a.category, "product_name": a.product_name, "brand": a.brand, "model": a.model, "serial_number": a.serial_number, "bit_number": a.bit_number, "reg_no": a.reg_no, "hostname": a.hostname, "os": a.os, "os_version": a.os_version, "device_role": a.device_role, "quantity": a.quantity, "warranty_vendor": a.warranty_vendor, "warranty_start": a.warranty_start, "warranty_end": a.warranty_end, "license_start": a.license_start, "license_end": a.license_end, "priority": a.priority, "product_replace": a.product_replace, "accs_replace": a.accs_replace, "status": a.status}
            for a in Asset.query.order_by(Asset.id).all()
        ])
        write_rows_to_csv(zf, "network_ranges.csv", ["id", "site_name", "range_start", "range_end", "purpose"], [
            {"id": n.id, "site_name": n.site.site_name if n.site else "", "range_start": n.range_start, "range_end": n.range_end, "purpose": n.purpose}
            for n in NetworkRange.query.order_by(NetworkRange.id).all()
        ])
        zf.writestr("README.txt", "PCIRC data migration package. Import CSV files through the PCIRC Import CSV module or keep as backup evidence.\n")
    return zip_path




PHOTO_REQUIRED_TEMPLATES = {
    "UPS": ["Front", "Rear", "LCD", "Battery", "Serial Number", "Rack Position"],
    "Firewall": ["Front", "Rear", "Serial Number", "Interface LEDs"],
    "Switch": ["Front", "Rear", "Ports", "Rack Position", "Serial Number"],
    "Storage": ["Front", "Rear", "HDD Bay", "Controller", "Serial Number"],
    "DRMS": ["Front", "Rear", "Monitor", "Serial Number"],
    "iFilter": ["Front", "Rear", "Network Ports", "Serial Number"],
    "INET": ["Front", "Rear", "Serial Number", "Network Ports"],
    "IP KVM": ["Front", "Rear", "Console", "Serial Number"],
    "TAP": ["Front", "Rear", "Ports", "Serial Number"],
    "Aggregator": ["Front", "Rear", "Ports", "Serial Number"],
    "Inverter": ["Front", "Rear", "Display", "Serial Number"],
}

ALLOWED_PHOTO_EXTENSIONS = {".jpg", ".jpeg", ".png", ".webp", ".bmp"}


def required_photo_types(category):
    """Return required evidence photo names for an asset category."""
    category = (category or "").strip()
    return PHOTO_REQUIRED_TEMPLATES.get(category, ["Front", "Rear", "Serial Number"])


def compute_file_sha256(path):
    """Calculate SHA-256 checksum for an uploaded photo to support duplicate detection."""
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def get_image_resolution(path):
    """Read basic image resolution using Pillow when available; return blank on failure."""
    try:
        from PIL import Image
        with Image.open(path) as image:
            return f"{image.width}x{image.height}"
    except Exception:
        return ""


def photo_storage_usage_bytes():
    """Return the total stored file size for all registered photos."""
    total = db.session.query(func.coalesce(func.sum(PhotoRecord.file_size), 0)).scalar()
    return int(total or 0)


def format_bytes(value):
    """Format byte counts into a compact human-readable storage value."""
    value = float(value or 0)
    for unit in ["B", "KB", "MB", "GB", "TB"]:
        if value < 1024 or unit == "TB":
            return f"{value:.1f} {unit}" if unit != "B" else f"{int(value)} B"
        value /= 1024
    return f"{value:.1f} TB"


def missing_photo_summary(limit=100):
    """Build a list of assets whose required photo template is incomplete."""
    rows = []
    assets = Asset.query.filter(Asset.deleted_at.is_(None)).order_by(Asset.product_name).limit(1000).all()
    for asset in assets:
        required = required_photo_types(asset.category)
        uploaded = {
            (p.photo_type or "").strip()
            for p in asset.photos
            if p.status in {"Pending Review", "Approved"} and (p.photo_type or "").strip()
        }
        missing = [item for item in required if item not in uploaded]
        if missing:
            rows.append({"asset": asset, "required": required, "uploaded": sorted(uploaded), "missing": missing})
        if len(rows) >= limit:
            break
    return rows


def save_photo_record(file_storage, asset_id=None, maintenance_id=None, photo_type="General", source="Web Upload"):
    """Save an uploaded photo, calculate metadata, and create a PhotoRecord row."""
    if not file_storage or not file_storage.filename:
        raise ValueError("No photo file selected.")
    original_name = secure_filename(file_storage.filename)
    suffix = Path(original_name).suffix.lower()
    if suffix not in ALLOWED_PHOTO_EXTENSIONS:
        raise ValueError("Unsupported photo type. Use JPG, PNG, WEBP, or BMP.")
    photo_dir = Path(app.config["UPLOAD_FOLDER"]) / "photos"
    photo_dir.mkdir(parents=True, exist_ok=True)
    stamp = datetime.utcnow().strftime("%Y%m%d_%H%M%S_%f")
    stored_name = f"{stamp}_{original_name}"
    absolute_path = photo_dir / stored_name
    file_storage.save(absolute_path)
    checksum = compute_file_sha256(absolute_path)
    duplicate = PhotoRecord.query.filter_by(sha256=checksum).first()
    photo = PhotoRecord(
        asset_id=asset_id,
        maintenance_id=maintenance_id,
        uploaded_by=current_user.id if current_user.is_authenticated else None,
        original_filename=file_storage.filename,
        stored_filename=stored_name,
        relative_path=f"photos/{stored_name}",
        photo_type=photo_type or "General",
        status="Pending Review",
        sha256=checksum,
        file_size=absolute_path.stat().st_size,
        resolution=get_image_resolution(absolute_path),
        duplicate_of_id=duplicate.id if duplicate else None,
        source=source,
    )
    db.session.add(photo)
    db.session.flush()
    if asset_id:
        add_timeline(asset_id, "Photo Uploaded", f"{photo.photo_type} photo uploaded", file_storage.filename)
    add_audit("CREATE", "photo", photo.id, "filename", "", file_storage.filename)
    create_notification("Photo uploaded", f"{file_storage.filename} is pending review.", "Photo", "Normal", link_url=url_for("photo_management"))
    return photo

def add_timeline(asset_id, event_type, title, description="", reference_no=""):
    """Append one lifecycle event to an asset timeline."""
    if not asset_id:
        return None
    event = AssetTimeline(
        asset_id=asset_id,
        event_type=event_type,
        title=title,
        description=description or "",
        reference_no=reference_no or "",
        user_id=current_user.id if current_user.is_authenticated else None,
    )
    db.session.add(event)
    return event


def create_notification(title, message="", category="General", priority="Normal", user_id=None, link_url=""):
    """Create an in-app notification for one user or all active users when user_id is omitted."""
    recipients = []
    if user_id:
        user = User.query.get(user_id)
        recipients = [user] if user else []
    else:
        recipients = User.query.filter(User.status == "ACTIVE").all()
    for recipient in recipients:
        db.session.add(Notification(
            user_id=recipient.id,
            category=category,
            title=title,
            message=message or "",
            priority=priority,
            link_url=link_url or "",
        ))


def unread_notification_count():
    """Return unread notification count for the current logged-in user."""
    if not current_user.is_authenticated:
        return 0
    try:
        return Notification.query.filter_by(user_id=current_user.id, is_read=False, is_archived=False).count()
    except Exception:
        return 0


def workflow_recent_activity(limit=10):
    """Return recent timeline and notification events for the dashboard."""
    timeline = AssetTimeline.query.order_by(AssetTimeline.created_at.desc()).limit(limit).all()
    notes = Notification.query.filter(Notification.user_id == current_user.id, Notification.is_archived.is_(False)).order_by(Notification.created_at.desc()).limit(limit).all() if current_user.is_authenticated else []
    return {"timeline": timeline, "notifications": notes}


def csv_response(filename, headers, rows):
    """Build a CSV download response without requiring extra export dependencies."""
    import io
    buffer = io.StringIO()
    writer = csv.writer(buffer)
    writer.writerow(headers)
    writer.writerows(rows)
    return Response(buffer.getvalue().encode("utf-8-sig"), mimetype="text/csv", headers={"Content-Disposition": f"attachment; filename={filename}"})

def admin_required(fn):
    """Restrict a view to Admin and Superuser roles."""
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if not current_user.is_authenticated or not is_admin_user(current_user):
            return "Admin only", 403
        return fn(*args, **kwargs)
    return wrapper


def superuser_required(fn):
    """Restrict a view to the protected built-in Superuser account only."""
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if not current_user.is_authenticated or not is_superuser_account(current_user):
            return "Superuser only", 403
        return fn(*args, **kwargs)
    return wrapper

def audit_hash(previous_hash, action, entity, entity_id, field_name, old_value, new_value, created_at):
    payload = "|".join([previous_hash or "", action or "", entity or "", str(entity_id or ""), field_name or "", str(old_value or ""), str(new_value or ""), created_at.isoformat()])
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()

def add_audit(action, entity, entity_id="", field_name="", old_value="", new_value=""):
    previous = AuditLog.query.order_by(AuditLog.id.desc()).first()
    created_at = datetime.utcnow()
    previous_hash = previous.record_hash if previous else "GENESIS"
    record_hash = audit_hash(previous_hash, action, entity, entity_id, field_name, old_value, new_value, created_at)
    db.session.add(AuditLog(
        user_id=current_user.id if current_user.is_authenticated else None,
        action=action, entity=entity, entity_id=str(entity_id or ""), field_name=field_name or "",
        old_value=str(old_value or ""), new_value=str(new_value or ""),
        previous_hash=previous_hash, record_hash=record_hash, created_at=created_at,
    ))

def verify_audit_chain():
    logs = AuditLog.query.order_by(AuditLog.id).all()
    previous = "GENESIS"
    for log in logs:
        expected = audit_hash(previous, log.action, log.entity, log.entity_id, log.field_name, log.old_value, log.new_value, log.created_at)
        if log.previous_hash != previous or log.record_hash != expected:
            return False, log.id
        previous = log.record_hash
    return True, None

def asset_form_values(form):
    return {
        "site_id": safe_int(form.get("site_id"), None),
        "category": form.get("category"), "product_name": form.get("product_name"), "brand": form.get("brand"),
        "model": form.get("model"), "serial_number": form.get("serial_number"), "bit_number": form.get("bit_number"),
        "reg_no": form.get("reg_no"), "hostname": form.get("hostname"), "os": form.get("os"), "os_version": form.get("os_version"),
        "device_role": form.get("device_role"), "quantity": safe_int(form.get("quantity"), 1), "warranty_vendor": form.get("warranty_vendor"),
        "warranty_start": parse_date(form.get("warranty_start")), "warranty_end": parse_date(form.get("warranty_end")),
        "license_start": parse_date(form.get("license_start")), "license_end": parse_date(form.get("license_end")),
        "priority": form.get("priority") or "Normal", "product_replace": form.get("product_replace") or "NO",
        "accs_replace": form.get("accs_replace") or "NO", "status": form.get("status") or "Active",
    }

def apply_asset_values(asset, values):
    for key, value in values.items():
        setattr(asset, key, value)


def next_reference(prefix):
    year = date.today().year
    like = f"{prefix}-{year}-%"
    last = MaintenanceRecord.query.filter(MaintenanceRecord.reference_no.like(like)).order_by(MaintenanceRecord.id.desc()).first()
    number = 1
    if last and last.reference_no:
        try:
            number = int(last.reference_no.rsplit("-", 1)[-1]) + 1
        except ValueError:
            number = last.id + 1
    return f"{prefix}-{year}-{number:04d}"

def save_uploaded_file(file_storage, folder, allowed_extensions=None):
    if not file_storage or not file_storage.filename:
        return None
    if allowed_extensions:
        ext = file_storage.filename.rsplit(".", 1)[-1].lower() if "." in file_storage.filename else ""
        if ext not in allowed_extensions:
            return None
    safe_name = secure_filename(file_storage.filename)
    target_dir = Path(current_app_upload_folder()) / folder
    target_dir.mkdir(parents=True, exist_ok=True)
    stamp = datetime.utcnow().strftime("%Y%m%d%H%M%S")
    stored = f"{stamp}_{safe_name}"
    file_storage.save(target_dir / stored)
    return f"{folder}/{stored}"

def current_app_upload_folder():
    return Path(os.getenv("PCIRC_UPLOAD_FOLDER", Path(__file__).parent / "uploads"))


def create_app():
    app = Flask(__name__)
    app.config["SECRET_KEY"] = os.getenv("SECRET_KEY", "change-this-secret")

    # PCIRC v1.0.9 fix:
    # Always use the bundled migrated SQLite database in ./instance/pcirc.db
    # unless DATABASE_URL is explicitly set to a non-empty value outside the default .env.
    # This prevents the dashboard from showing 0 records because Flask/SQLAlchemy
    # opened a new empty database from a different working directory.
    bundled_db_path = Path(__file__).parent / "instance" / "pcirc.db"
    bundled_db_path.parent.mkdir(parents=True, exist_ok=True)
    database_url = os.getenv("DATABASE_URL", "").strip()
    if not database_url or database_url == "sqlite:///apwms.db" or database_url == "sqlite:///pcirc.db":
        database_url = f"sqlite:///{bundled_db_path.as_posix()}"
    app.config["SQLALCHEMY_DATABASE_URI"] = database_url
    app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False
    app.config["UPLOAD_FOLDER"] = str(Path(__file__).parent / "uploads")
    Path(app.config["UPLOAD_FOLDER"]).mkdir(parents=True, exist_ok=True)
    os.environ["PCIRC_UPLOAD_FOLDER"] = app.config["UPLOAD_FOLDER"]
    db.init_app(app)
    login_manager.init_app(app)

    with app.app_context():
        db.create_all()
        ensure_enterprise_schema()
        ensure_system_features()

    @app.context_processor
    def inject_globals():
        """Inject shared template values used by dropdowns, badges, and common layout elements."""
        return {"now": datetime.utcnow, "app_version": APP_VERSION, "categories": get_asset_categories(), "priorities": PRIORITIES, "statuses": STATUSES, "roles": ROLES, "is_admin_user": is_admin_user, "is_superuser_account": is_superuser_account, "unread_notification_count": unread_notification_count, "format_bytes": format_bytes, "is_feature_enabled": is_feature_enabled}

    @app.before_request
    def require_password_change():
        """Force users with expired passwords to change them before accessing PCIRC."""
        allowed_endpoints = {"login", "logout", "change_password", "static"}
        if current_user.is_authenticated and getattr(current_user, "password_expired", False):
            if request.endpoint not in allowed_endpoints:
                return redirect(url_for("change_password"))

    @app.before_request
    def enforce_feature_flags():
        """Block server-side access to disabled modules instead of only hiding navigation links."""
        allowed_endpoints = {"login", "logout", "change_password", "static", "dashboard", "about", "system_management", "system_feature_toggle"}
        if not request.endpoint or request.endpoint in allowed_endpoints:
            return None
        feature_key = feature_key_for_endpoint(request.endpoint)
        if feature_key and not is_feature_enabled(feature_key):
            abort(403, description=f"Feature disabled by Superuser: {feature_key}")
        return None

    @app.route("/login", methods=["GET", "POST"])
    def login():
        if request.method == "POST":
            username = request.form.get("username", "")
            user = User.query.filter_by(username=username).first()
            ok = bool(user and user.status == "ACTIVE" and check_password_hash(user.password_hash, request.form.get("password", "")))
            db.session.add(LoginLog(user_id=user.id if user else None, username=username, ip_address=request.remote_addr, success=ok))
            db.session.commit()
            if not ok:
                return render_template("login.html", error="Invalid login or inactive user")
            login_user(user)
            # Clear stale access-warning flashes created before authentication.
            # Without this, "Please log in to access this page." can appear on the dashboard after a successful login.
            session.pop("_flashes", None)
            if getattr(user, "password_expired", False):
                return redirect(url_for("change_password"))
            return redirect(url_for("dashboard"))
        return render_template("login.html", error=None)

    @app.route("/logout")
    @login_required
    def logout():
        logout_user()
        return redirect(url_for("login"))

    @app.route("/change-password", methods=["GET", "POST"])
    @login_required
    def change_password():
        """Let users replace an expired/default password before accessing the system."""
        if request.method == "POST":
            current_password = request.form.get("current_password", "")
            new_password = request.form.get("new_password", "")
            confirm_password = request.form.get("confirm_password", "")
            if not check_password_hash(current_user.password_hash, current_password):
                return render_template("change_password.html", error="Current password is incorrect")
            if new_password != confirm_password:
                return render_template("change_password.html", error="New password and confirmation do not match")
            policy_error = password_policy_error(new_password)
            if policy_error:
                return render_template("change_password.html", error=policy_error)
            if check_password_hash(current_user.password_hash, new_password):
                return render_template("change_password.html", error="New password must be different from the current password")
            current_user.password_hash = generate_password_hash(new_password)
            current_user.password_expired = False
            add_audit("UPDATE", "user", current_user.id, "password", "EXPIRED", "CHANGED_BY_USER")
            db.session.commit()
            flash("Password changed successfully")
            return redirect(url_for("dashboard"))
        return render_template("change_password.html", error=None)

    @app.route("/")
    @login_required
    def dashboard():
        today = date.today()
        active = Asset.query.filter(Asset.deleted_at.is_(None))
        stats = {
            "assets": active.count(),
            "expiringWarranty": active.filter(Asset.warranty_end >= today, Asset.warranty_end <= today + timedelta(days=90)).count(),
            "expiringLicense": active.filter(Asset.license_end >= today, Asset.license_end <= today + timedelta(days=90)).count(),
            "productReplaced": active.filter(Asset.product_replace == "YES").count(),
            "accsReplaced": active.filter(Asset.accs_replace == "YES").count(),
            "deleted": Asset.query.filter(Asset.deleted_at.isnot(None)).count(),
            "cmOpen": MaintenanceRecord.query.filter(MaintenanceRecord.record_type == "CM", MaintenanceRecord.status.in_(["Open", "In Progress"])).count(),
            "cmCompleted": MaintenanceRecord.query.filter(MaintenanceRecord.record_type == "CM", MaintenanceRecord.status == "Completed").count(),
            "pmDue": MaintenanceRecord.query.filter(MaintenanceRecord.record_type == "PM", MaintenanceRecord.status.in_(["Scheduled", "In Progress"])).count(),
            "pmCompleted": MaintenanceRecord.query.filter(MaintenanceRecord.record_type == "PM", MaintenanceRecord.status == "Completed").count(),
            "documents": DocumentRecord.query.count() + KewpaDocument.query.count(),
            "photosToday": PhotoRecord.query.filter(PhotoRecord.created_at >= datetime.combine(today, datetime.min.time())).count(),
            "photosPending": PhotoRecord.query.filter_by(status="Pending Review").count(),
            "photosMissing": len(missing_photo_summary(limit=1000)),
            "photoStorage": format_bytes(photo_storage_usage_bytes()),
        }
        by_category = db.session.query(Asset.category, func.count(Asset.id).label("total")).filter(Asset.deleted_at.is_(None)).group_by(Asset.category).order_by(Asset.category).all()
        by_zone = db.session.query(Zone.zone_name, func.count(Asset.id).label("total")).join(Site, Site.zone_id == Zone.id).join(Asset, Asset.site_id == Site.id).filter(Asset.deleted_at.is_(None)).group_by(Zone.zone_name).order_by(Zone.zone_name).all()
        recent = active.order_by(Asset.id.desc()).limit(10).all()
        soon = active.filter(or_(and_(Asset.warranty_end >= today, Asset.warranty_end <= today + timedelta(days=90)), and_(Asset.license_end >= today, Asset.license_end <= today + timedelta(days=90)))).order_by(Asset.warranty_end.asc()).limit(10).all()
        activity = workflow_recent_activity()
        return render_template("dashboard.html", stats=stats, by_category=by_category, by_zone=by_zone, recent=recent, soon=soon, activity=activity)

    @app.route("/assets")
    @login_required
    def assets():
        query = Asset.query.join(Site, isouter=True).join(Zone, Site.zone_id == Zone.id, isouter=True).filter(Asset.deleted_at.is_(None))
        filters = request.args
        if filters.get("zone_id"):
            query = query.filter(Zone.id == int(filters["zone_id"]))
        if filters.get("site_id"):
            query = query.filter(Asset.site_id == int(filters["site_id"]))
        if filters.get("category"):
            query = query.filter(Asset.category == filters["category"])
        if filters.get("product_replace"):
            query = query.filter(Asset.product_replace == filters["product_replace"])
        if filters.get("accs_replace"):
            query = query.filter(Asset.accs_replace == filters["accs_replace"])
        if filters.get("search"):
            term = f"%{filters['search']}%"
            query = query.outerjoin(AssetNetwork).filter(or_(Asset.hostname.ilike(term), Asset.serial_number.ilike(term), Asset.bit_number.ilike(term), Asset.product_name.ilike(term), Asset.brand.ilike(term), Asset.model.ilike(term), AssetNetwork.ip_address.ilike(term)))
        asset_rows = query.order_by(Zone.zone_name, Site.site_name, Asset.category, Asset.hostname).all()

        zones = Zone.query.order_by(Zone.zone_name).all()
        selected_zone_id = filters.get("zone_id")
        if selected_zone_id:
            site_options = Site.query.filter(Site.zone_id == int(selected_zone_id)).order_by(Site.site_name).all()
        else:
            site_options = Site.query.order_by(Site.site_name).all()

        sites_by_zone = {}
        for site in Site.query.order_by(Site.site_name).all():
            sites_by_zone.setdefault(str(site.zone_id), []).append({"id": site.id, "name": site.site_name})

        return render_template(
            "assets.html",
            assets=asset_rows,
            zones=zones,
            sites=site_options,
            sites_by_zone=sites_by_zone,
            filters=filters,
        )

    @app.route("/assets/new")
    @login_required
    def asset_new():
        return render_template("asset_form.html", asset=None, sites=Site.query.order_by(Site.site_name).all())

    @app.route("/assets", methods=["POST"])
    @login_required
    def asset_create():
        asset = Asset()
        apply_asset_values(asset, asset_form_values(request.form))
        db.session.add(asset)
        db.session.flush()
        if request.form.get("ip_address"):
            db.session.add(AssetNetwork(asset_id=asset.id, ip_address=request.form.get("ip_address"), access_method=request.form.get("access_method"), access_port=request.form.get("access_port"), purpose=request.form.get("ip_purpose")))
        add_audit("CREATE", "asset", asset.id, "asset", "", json.dumps(request.form.to_dict(), default=str))
        add_timeline(asset.id, "Asset Created", "Asset registered", f"{asset.product_name or asset.hostname or asset.serial_number} was registered in PCIRC.")
        create_notification("New asset registered", asset.product_name or asset.hostname or asset.serial_number or "Asset", "Asset", "Normal", link_url=url_for("asset_detail", asset_id=asset.id))
        db.session.commit()
        flash("Asset created")
        return redirect(url_for("assets"))

    @app.route("/assets/<int:asset_id>")
    @login_required
    def asset_detail(asset_id):
        asset = Asset.query.get_or_404(asset_id)
        timeline = AssetTimeline.query.filter_by(asset_id=asset.id).order_by(AssetTimeline.created_at.desc()).limit(200).all()
        photos = PhotoRecord.query.filter_by(asset_id=asset.id).order_by(PhotoRecord.created_at.desc()).all()
        return render_template("asset_detail.html", asset=asset, net=asset.network, kewpa_docs=asset.kewpa_documents, maintenance=asset.maintenance_records, documents=asset.documents, timeline=timeline, photos=photos, required_photos=required_photo_types(asset.category))

    @app.route("/assets/<int:asset_id>/edit", methods=["GET", "POST"])
    @login_required
    def asset_edit(asset_id):
        asset = Asset.query.get_or_404(asset_id)
        if request.method == "POST":
            values = asset_form_values(request.form)
            for key, new in values.items():
                old = getattr(asset, key)
                if old != new:
                    add_audit("UPDATE", "asset", asset.id, key, old, new)
            apply_asset_values(asset, values)
            net = asset.network[0] if asset.network else None
            if request.form.get("ip_address"):
                if not net:
                    net = AssetNetwork(asset_id=asset.id)
                    db.session.add(net)
                for key, form_key in [("ip_address", "ip_address"), ("access_method", "access_method"), ("access_port", "access_port"), ("purpose", "ip_purpose")]:
                    old = getattr(net, key)
                    new = request.form.get(form_key)
                    if old != new:
                        add_audit("UPDATE", "asset_network", asset.id, key, old, new)
                    setattr(net, key, new)
            add_timeline(asset.id, "Asset Updated", "Asset details updated", "Asset fields were modified.")
            create_notification("Asset updated", asset.product_name or asset.hostname or asset.serial_number or "Asset", "Asset", "Normal", link_url=url_for("asset_detail", asset_id=asset.id))
            db.session.commit()
            flash("Asset updated")
            return redirect(url_for("asset_detail", asset_id=asset.id))
        return render_template("asset_form.html", asset=asset, sites=Site.query.order_by(Site.site_name).all())

    @app.route("/assets/<int:asset_id>/delete", methods=["POST"])
    @login_required
    def asset_delete(asset_id):
        asset = Asset.query.get_or_404(asset_id)
        reason = request.form.get("reason") or "No reason"
        asset.status = "Deleted"
        asset.deleted_at = datetime.utcnow()
        asset.delete_reason = reason
        add_audit("DELETE", "asset", asset.id, "delete_reason", "", reason)
        add_timeline(asset.id, "Asset Deleted", "Asset marked as deleted", reason)
        create_notification("Asset deleted", asset.product_name or asset.hostname or asset.serial_number or "Asset", "Asset", "High", link_url=url_for("asset_detail", asset_id=asset.id))
        db.session.commit()
        flash("Asset deleted")
        return redirect(url_for("assets"))

    @app.route("/sites")
    @login_required
    def sites():
        site_rows = db.session.query(Site, Zone.zone_name, func.count(Asset.id).label("asset_count")).join(Zone).outerjoin(Asset, and_(Asset.site_id == Site.id, Asset.deleted_at.is_(None))).group_by(Site.id, Zone.zone_name).order_by(Zone.id, Site.site_name).all()
        return render_template("sites.html", sites=site_rows)

    @app.route("/network")
    @login_required
    def network():
        ranges = NetworkRange.query.join(Site).order_by(Site.site_name, NetworkRange.range_start).all()
        ips = AssetNetwork.query.join(Asset).join(Site, Asset.site_id == Site.id, isouter=True).filter(Asset.deleted_at.is_(None)).order_by(Site.site_name, AssetNetwork.ip_address).limit(500).all()
        return render_template("network.html", ranges=ranges, ips=ips)

    @app.route("/ports")
    @login_required
    def ports():
        abort(404)


    @app.route("/kewpa")
    @login_required
    def kewpa_documents():
        query = KewpaDocument.query.outerjoin(Asset).outerjoin(Site, KewpaDocument.site_id == Site.id)
        if request.args.get("site_id"):
            query = query.filter(KewpaDocument.site_id == int(request.args["site_id"]))
        if request.args.get("category"):
            query = query.filter(KewpaDocument.category == request.args["category"])
        if request.args.get("match_status"):
            query = query.filter(KewpaDocument.match_status == request.args["match_status"])
        if request.args.get("search"):
            term = f"%{request.args['search']}%"
            query = query.filter(or_(KewpaDocument.serial_number.ilike(term), KewpaDocument.original_filename.ilike(term), Asset.bit_number.ilike(term), Asset.product_name.ilike(term)))
        docs = query.order_by(KewpaDocument.match_status, KewpaDocument.category, KewpaDocument.original_filename).limit(1000).all()
        sites = Site.query.order_by(Site.site_name).all()
        stats = {
            "total": KewpaDocument.query.count(),
            "matched": KewpaDocument.query.filter_by(match_status="MATCHED").count(),
            "created": KewpaDocument.query.filter_by(match_status="CREATED_ASSET").count(),
            "unmatched": KewpaDocument.query.filter_by(match_status="UNMATCHED").count(),
        }
        return render_template("kewpa.html", docs=docs, sites=sites, stats=stats, filters=request.args)


    @app.route("/maintenance")
    @login_required
    def maintenance():
        record_type = request.args.get("type", "")
        status = request.args.get("status", "")
        query = MaintenanceRecord.query.outerjoin(Asset).outerjoin(Site, MaintenanceRecord.site_id == Site.id)
        if record_type in ["CM", "PM"]:
            query = query.filter(MaintenanceRecord.record_type == record_type)
        if status:
            query = query.filter(MaintenanceRecord.status == status)
        if request.args.get("search"):
            term = f"%{request.args['search']}%"
            query = query.filter(or_(MaintenanceRecord.reference_no.ilike(term), MaintenanceRecord.issue.ilike(term), MaintenanceRecord.action_taken.ilike(term), Asset.serial_number.ilike(term), Asset.product_name.ilike(term)))
        records = query.order_by(MaintenanceRecord.date_reported.desc(), MaintenanceRecord.id.desc()).limit(1000).all()
        stats = {
            "cm_open": MaintenanceRecord.query.filter(MaintenanceRecord.record_type == "CM", MaintenanceRecord.status.in_(["Open", "In Progress"])).count(),
            "cm_completed": MaintenanceRecord.query.filter(MaintenanceRecord.record_type == "CM", MaintenanceRecord.status == "Completed").count(),
            "pm_due": MaintenanceRecord.query.filter(MaintenanceRecord.record_type == "PM", MaintenanceRecord.status.in_(["Scheduled", "In Progress"])).count(),
            "pm_completed": MaintenanceRecord.query.filter(MaintenanceRecord.record_type == "PM", MaintenanceRecord.status == "Completed").count(),
        }
        return render_template("maintenance.html", records=records, stats=stats, filters=request.args)

    @app.route("/maintenance/new/<record_type>", methods=["GET", "POST"])
    @login_required
    def maintenance_new(record_type):
        record_type = record_type.upper()
        if record_type not in ["CM", "PM"]:
            flash("Invalid maintenance type")
            return redirect(url_for("maintenance"))
        assets = Asset.query.filter(Asset.deleted_at.is_(None)).order_by(Asset.product_name, Asset.serial_number).limit(2000).all()
        sites = Site.query.order_by(Site.site_name).all()
        if request.method == "POST":
            asset = Asset.query.get(request.form.get("asset_id")) if request.form.get("asset_id") else None
            reference = request.form.get("reference_no") or next_reference(record_type)
            before_path = save_uploaded_file(request.files.get("before_photo"), "maintenance", {"png", "jpg", "jpeg", "gif", "webp"})
            after_path = save_uploaded_file(request.files.get("after_photo"), "maintenance", {"png", "jpg", "jpeg", "gif", "webp"})
            doc_path = save_uploaded_file(request.files.get("document"), "maintenance", {"pdf", "doc", "docx", "xls", "xlsx", "txt", "csv", "png", "jpg", "jpeg"})
            rec = MaintenanceRecord(
                record_type=record_type,
                reference_no=reference,
                asset_id=asset.id if asset else None,
                site_id=asset.site_id if asset and asset.site_id else (int(request.form.get("site_id")) if request.form.get("site_id") else None),
                date_reported=parse_date(request.form.get("date_reported")) or date.today(),
                date_completed=parse_date(request.form.get("date_completed")),
                issue=request.form.get("issue"),
                root_cause=request.form.get("root_cause"),
                action_taken=request.form.get("action_taken"),
                replacement_part=request.form.get("replacement_part"),
                technician=request.form.get("technician"),
                physical_condition=request.form.get("physical_condition"),
                cleaning_status=request.form.get("cleaning_status"),
                inventory_status=request.form.get("inventory_status"),
                warranty_status=request.form.get("warranty_status"),
                network_status=request.form.get("network_status"),
                status=request.form.get("status") or ("Open" if record_type == "CM" else "Scheduled"),
                remarks=request.form.get("remarks"),
                before_photo=before_path,
                after_photo=after_path,
                document_path=doc_path,
                created_by=current_user.id,
            )
            db.session.add(rec)
            db.session.flush()
            add_audit("CREATE", "maintenance", rec.id, "reference_no", "", rec.reference_no)
            if rec.asset_id:
                add_timeline(rec.asset_id, f"{record_type} Created", f"{record_type} {rec.reference_no}", rec.issue or rec.action_taken or rec.remarks or "Maintenance record created.", rec.reference_no)
            create_notification(f"{record_type} record created", rec.reference_no, "Maintenance", "Normal", link_url=url_for("maintenance", type=record_type))
            db.session.commit()
            flash(f"{record_type} record created")
            return redirect(url_for("maintenance", type=record_type))
        return render_template("maintenance_form.html", record_type=record_type, assets=assets, sites=sites)

    @app.route("/documents")
    @login_required
    def documents():
        query = DocumentRecord.query.outerjoin(Site).outerjoin(Asset)
        if request.args.get("category"):
            query = query.filter(DocumentRecord.category == request.args["category"])
        if request.args.get("year"):
            query = query.filter(DocumentRecord.year == int(request.args["year"]))
        if request.args.get("site_id"):
            query = query.filter(DocumentRecord.site_id == int(request.args["site_id"]))
        if request.args.get("search"):
            term = f"%{request.args['search']}%"
            query = query.filter(or_(DocumentRecord.title.ilike(term), DocumentRecord.original_filename.ilike(term), DocumentRecord.remarks.ilike(term)))
        docs = query.order_by(DocumentRecord.category, DocumentRecord.year.desc(), DocumentRecord.uploaded_at.desc()).limit(1000).all()
        stats = {
            "documents": DocumentRecord.query.count(),
            "kewpa": KewpaDocument.query.count(),
            "cm": DocumentRecord.query.filter_by(category="Corrective Maintenance").count(),
            "pm": DocumentRecord.query.filter_by(category="Preventive Maintenance").count(),
        }
        sites = Site.query.order_by(Site.site_name).all()
        document_categories = ["KEW.PA-3", "Corrective Maintenance", "Preventive Maintenance", "Slides", "Contracts", "Network Diagrams", "Templates", "Other"]
        return render_template("documents.html", docs=docs, stats=stats, sites=sites, document_categories=document_categories, filters=request.args)

    @app.route("/documents/new", methods=["GET", "POST"])
    @login_required
    def document_new():
        assets = Asset.query.filter(Asset.deleted_at.is_(None)).order_by(Asset.product_name, Asset.serial_number).limit(2000).all()
        sites = Site.query.order_by(Site.site_name).all()
        document_categories = ["KEW.PA-3", "Corrective Maintenance", "Preventive Maintenance", "Slides", "Contracts", "Network Diagrams", "Templates", "Other"]
        if request.method == "POST":
            file_path = save_uploaded_file(request.files.get("document"), "documents", {"pdf", "doc", "docx", "xls", "xlsx", "txt", "csv", "png", "jpg", "jpeg"})
            if not file_path:
                flash("Document file required")
                return redirect(url_for("document_new"))
            doc = DocumentRecord(
                title=request.form.get("title") or request.files["document"].filename,
                category=request.form.get("category") or "Other",
                subcategory=request.form.get("subcategory"),
                year=safe_int(request.form.get("year"), date.today().year),
                site_id=int(request.form.get("site_id")) if request.form.get("site_id") else None,
                asset_id=int(request.form.get("asset_id")) if request.form.get("asset_id") else None,
                original_filename=request.files["document"].filename,
                stored_filename=Path(file_path).name,
                relative_path=file_path,
                version=request.form.get("version") or "1.0",
                uploaded_by=current_user.id,
                remarks=request.form.get("remarks"),
            )
            db.session.add(doc)
            db.session.flush()
            add_audit("CREATE", "document", doc.id, "title", "", doc.title)
            if doc.asset_id:
                add_timeline(doc.asset_id, "Document Uploaded", doc.title, doc.category or "Document")
            create_notification("Document uploaded", doc.title, "Document", "Normal", link_url=url_for("documents"))
            db.session.commit()
            flash("Document uploaded")
            return redirect(url_for("documents"))
        return render_template("document_form.html", assets=assets, sites=sites, document_categories=document_categories)

    @app.route("/uploads/<path:filename>")
    @login_required
    def uploaded_file(filename):
        return send_from_directory(app.config["UPLOAD_FOLDER"], filename)


    @app.route("/asset-timeline")
    @login_required
    def asset_timeline():
        """Show the enterprise asset timeline across all assets."""
        query = AssetTimeline.query.join(Asset)
        if request.args.get("asset_id"):
            query = query.filter(AssetTimeline.asset_id == int(request.args["asset_id"]))
        if request.args.get("event_type"):
            query = query.filter(AssetTimeline.event_type == request.args["event_type"])
        if request.args.get("search"):
            term = f"%{request.args['search']}%"
            query = query.filter(or_(AssetTimeline.title.ilike(term), AssetTimeline.description.ilike(term), Asset.serial_number.ilike(term), Asset.product_name.ilike(term), Asset.hostname.ilike(term)))
        events = query.order_by(AssetTimeline.created_at.desc()).limit(500).all()
        return render_template("asset_timeline.html", events=events, filters=request.args)

    @app.route("/notifications", methods=["GET", "POST"])
    @login_required
    def notifications():
        """Display notifications and let users update notification preferences."""
        if request.method == "POST":
            categories = ["PM Due", "CM Assigned", "Approval", "Password Expiry", "Backup Status", "Security", "Maintenance", "Asset"]
            for category in categories:
                setting = NotificationSetting.query.filter_by(user_id=current_user.id, category=category).first()
                if not setting:
                    setting = NotificationSetting(user_id=current_user.id, category=category)
                    db.session.add(setting)
                key = category.lower().replace(" ", "_")
                setting.in_app = bool(request.form.get(f"{key}_in_app"))
                setting.telegram = bool(request.form.get(f"{key}_telegram"))
                setting.email = bool(request.form.get(f"{key}_email"))
            add_audit("UPDATE", "notification_settings", current_user.id, "preferences", "", "UPDATED")
            db.session.commit()
            flash("Notification preferences updated")
            return redirect(url_for("notifications"))
        query = Notification.query.filter_by(user_id=current_user.id, is_archived=False)
        if request.args.get("category"):
            query = query.filter(Notification.category == request.args["category"])
        if request.args.get("status") == "unread":
            query = query.filter(Notification.is_read.is_(False))
        notes = query.order_by(Notification.created_at.desc()).limit(300).all()
        settings = NotificationSetting.query.filter_by(user_id=current_user.id).order_by(NotificationSetting.category).all()
        return render_template("notifications.html", notes=notes, settings=settings)

    @app.route("/notifications/mark-all-read", methods=["POST"])
    @login_required
    def notifications_mark_all_read():
        """Mark every visible user notification as read."""
        Notification.query.filter_by(user_id=current_user.id, is_read=False).update({"is_read": True})
        add_audit("UPDATE", "notification", current_user.id, "is_read", "False", "True")
        db.session.commit()
        return redirect(url_for("notifications"))

    @app.route("/notifications/<int:notification_id>/read", methods=["POST"])
    @login_required
    def notification_read(notification_id):
        """Mark one notification as read."""
        note = Notification.query.filter_by(id=notification_id, user_id=current_user.id).first_or_404()
        note.is_read = True
        db.session.commit()
        return redirect(url_for("notifications"))

    @app.route("/notifications/<int:notification_id>/archive", methods=["POST"])
    @login_required
    def notification_archive(notification_id):
        """Archive one notification from the user's active notification list."""
        note = Notification.query.filter_by(id=notification_id, user_id=current_user.id).first_or_404()
        note.is_archived = True
        db.session.commit()
        return redirect(url_for("notifications"))

    @app.route("/search")
    @login_required
    def global_search():
        """Search assets, maintenance records, users, documents and timeline events from one page."""
        q = (request.args.get("q") or "").strip()
        asset_results, maintenance_results, user_results, document_results, timeline_results = [], [], [], [], []
        if q:
            term = f"%{q}%"
            asset_query = Asset.query.outerjoin(Site).outerjoin(Zone).filter(Asset.deleted_at.is_(None)).filter(or_(Asset.serial_number.ilike(term), Asset.product_name.ilike(term), Asset.hostname.ilike(term), Asset.category.ilike(term), Asset.brand.ilike(term), Asset.model.ilike(term), Site.site_name.ilike(term), Zone.zone_name.ilike(term)))
            if request.args.get("site_id"):
                asset_query = asset_query.filter(Asset.site_id == int(request.args["site_id"]))
            if request.args.get("category"):
                asset_query = asset_query.filter(Asset.category == request.args["category"])
            if request.args.get("status"):
                asset_query = asset_query.filter(Asset.status == request.args["status"])
            asset_results = asset_query.order_by(Asset.product_name).limit(100).all()
            maintenance_results = MaintenanceRecord.query.outerjoin(Asset).filter(or_(MaintenanceRecord.reference_no.ilike(term), MaintenanceRecord.issue.ilike(term), MaintenanceRecord.action_taken.ilike(term), MaintenanceRecord.technician.ilike(term), MaintenanceRecord.remarks.ilike(term), Asset.serial_number.ilike(term), Asset.product_name.ilike(term))).order_by(MaintenanceRecord.date_reported.desc()).limit(100).all()
            document_results = DocumentRecord.query.filter(or_(DocumentRecord.title.ilike(term), DocumentRecord.category.ilike(term), DocumentRecord.remarks.ilike(term), DocumentRecord.original_filename.ilike(term))).order_by(DocumentRecord.uploaded_at.desc()).limit(100).all()
            timeline_results = AssetTimeline.query.outerjoin(Asset).filter(or_(AssetTimeline.title.ilike(term), AssetTimeline.description.ilike(term), AssetTimeline.reference_no.ilike(term), Asset.serial_number.ilike(term), Asset.product_name.ilike(term))).order_by(AssetTimeline.created_at.desc()).limit(100).all()
            if is_admin_user(current_user):
                user_results = User.query.filter(or_(User.username.ilike(term), User.role.ilike(term), User.status.ilike(term))).order_by(User.username).limit(100).all()
        sites = Site.query.order_by(Site.site_name).all()
        return render_template("search.html", q=q, assets=asset_results, maintenance=maintenance_results, users=user_results, documents=document_results, timeline=timeline_results, sites=sites, filters=request.args)


    def build_photo_management_context(active_tab="gallery", forced_status=None):
        """Build shared Photo Management page data for gallery, review, missing, duplicate, and storage routes."""
        query = PhotoRecord.query.outerjoin(Asset).outerjoin(Site, Asset.site_id == Site.id).outerjoin(Zone, Site.zone_id == Zone.id)
        status_filter = forced_status or request.args.get("status")
        if status_filter:
            query = query.filter(PhotoRecord.status == status_filter)
        if request.args.get("asset_id"):
            query = query.filter(PhotoRecord.asset_id == int(request.args["asset_id"]))
        if request.args.get("site_id"):
            query = query.filter(Asset.site_id == int(request.args["site_id"]))
        if request.args.get("category"):
            query = query.filter(Asset.category == request.args["category"])
        if request.args.get("q"):
            term = f"%{request.args['q']}%"
            query = query.filter(or_(PhotoRecord.original_filename.ilike(term), PhotoRecord.photo_type.ilike(term), Asset.serial_number.ilike(term), Asset.product_name.ilike(term), Asset.hostname.ilike(term), Site.site_name.ilike(term), Zone.zone_name.ilike(term)))
        photos = query.order_by(PhotoRecord.created_at.desc()).limit(300).all()
        duplicate_hashes = db.session.query(PhotoRecord.sha256).filter(PhotoRecord.sha256.isnot(None)).group_by(PhotoRecord.sha256).having(func.count(PhotoRecord.id) > 1).all()
        filters = request.args.copy()
        if forced_status:
            filters = filters.copy()
            filters["status"] = forced_status
        stats = {
            "total": PhotoRecord.query.count(),
            "pending": PhotoRecord.query.filter_by(status="Pending Review").count(),
            "approved": PhotoRecord.query.filter_by(status="Approved").count(),
            "rejected": PhotoRecord.query.filter_by(status="Rejected").count(),
            "duplicates": len(duplicate_hashes),
            "storage": format_bytes(photo_storage_usage_bytes()),
            "missing": len(missing_photo_summary(limit=1000)),
        }
        return {
            "photos": photos,
            "stats": stats,
            "assets": Asset.query.filter(Asset.deleted_at.is_(None)).order_by(Asset.product_name).all(),
            "maintenance": MaintenanceRecord.query.order_by(MaintenanceRecord.created_at.desc()).limit(200).all(),
            "sites": Site.query.order_by(Site.site_name).all(),
            "missing_rows": missing_photo_summary(limit=100),
            "duplicate_rows": PhotoRecord.query.filter(PhotoRecord.duplicate_of_id.isnot(None)).order_by(PhotoRecord.created_at.desc()).limit(100).all(),
            "filters": filters,
            "required_templates": PHOTO_REQUIRED_TEMPLATES,
            "active_tab": active_tab,
        }

    @app.route("/photo-management", methods=["GET", "POST"])
    @app.route("/photo-management/gallery", methods=["GET", "POST"])
    @login_required
    def photo_management():
        """Display the Photo Gallery page and accept evidence photo uploads."""
        if request.method == "POST":
            try:
                asset_id = int(request.form.get("asset_id")) if request.form.get("asset_id") else None
                maintenance_id = int(request.form.get("maintenance_id")) if request.form.get("maintenance_id") else None
                photo_type = request.form.get("photo_type") or "General"
                files = request.files.getlist("photos")
                if not files:
                    raise ValueError("No photos selected.")
                for file_storage in files:
                    save_photo_record(file_storage, asset_id=asset_id, maintenance_id=maintenance_id, photo_type=photo_type)
                db.session.commit()
                flash("Photo upload completed and queued for review.")
            except Exception as exc:
                db.session.rollback()
                flash(f"Photo upload failed: {exc}")
            return redirect(url_for("photo_management"))
        return render_template("photo_management.html", **build_photo_management_context(active_tab="gallery"))

    @app.route("/photo-management/review")
    @login_required
    def photo_review_queue():
        """Display the Photo Review queue with Pending Review photos selected in the sidebar."""
        return render_template("photo_management.html", **build_photo_management_context(active_tab="review", forced_status="Pending Review"))

    @app.route("/photo-management/missing")
    @login_required
    def photo_missing_photos():
        """Display the Missing Photos view with the correct sidebar item highlighted."""
        return render_template("photo_management.html", **build_photo_management_context(active_tab="missing"))

    @app.route("/photo-management/duplicates")
    @login_required
    def photo_duplicate_photos():
        """Display the Duplicate Photos view with the correct sidebar item highlighted."""
        return render_template("photo_management.html", **build_photo_management_context(active_tab="duplicates"))

    @app.route("/photo-management/storage")
    @login_required
    def photo_storage_usage():
        """Display the Storage Usage view with the correct sidebar item highlighted."""
        return render_template("photo_management.html", **build_photo_management_context(active_tab="storage"))

    @app.route("/photo-management/<int:photo_id>/review", methods=["POST"])
    @login_required
    def photo_review(photo_id):
        """Approve, reject, or request re-upload for one photo evidence record."""
        if current_user.role not in {"SUPERUSER", "ADMIN", "MANAGER", "SUPERVISOR"}:
            abort(403)
        photo = PhotoRecord.query.get_or_404(photo_id)
        action = request.form.get("action") or "Pending Review"
        status_map = {
            "approve": "Approved",
            "reject": "Rejected",
            "reupload": "Need Re-upload",
            "pending": "Pending Review",
        }
        new_status = status_map.get(action, "Pending Review")
        old_status = photo.status
        photo.status = new_status
        photo.review_comment = request.form.get("review_comment") or photo.review_comment
        photo.reviewed_by = current_user.id
        photo.reviewed_at = datetime.utcnow()
        add_audit("UPDATE", "photo", photo.id, "status", old_status, new_status)
        if photo.asset_id:
            add_timeline(photo.asset_id, "Photo Review", f"{photo.photo_type} photo {new_status}", photo.review_comment or "")
        db.session.commit()
        flash(f"Photo marked as {new_status}.")
        return redirect(url_for("photo_management", status=request.args.get("status", "")))

    @app.route("/photo-management/<int:photo_id>/delete", methods=["POST"])
    @login_required
    @admin_required
    def photo_delete(photo_id):
        """Delete a photo record and remove its stored file; restricted to administrators."""
        photo = PhotoRecord.query.get_or_404(photo_id)
        path = Path(app.config["UPLOAD_FOLDER"]) / photo.relative_path
        old_name = photo.original_filename
        if path.exists():
            path.unlink()
        db.session.delete(photo)
        add_audit("DELETE", "photo", photo_id, "filename", old_name, "")
        db.session.commit()
        flash("Photo deleted.")
        return redirect(url_for("photo_management"))

    @app.route("/photo-management/export/<report_type>")
    @login_required
    def photo_report_export(report_type):
        """Export Photo Management CSV reports for audit and review."""
        if report_type == "photo-summary":
            rows = [[p.created_at, p.original_filename, p.photo_type, p.status, p.asset.serial_number if p.asset else "", p.asset.product_name if p.asset else "", p.asset.site.site_name if p.asset and p.asset.site else "", p.uploader.username if p.uploader else "SYSTEM", p.file_size, p.sha256] for p in PhotoRecord.query.order_by(PhotoRecord.created_at.desc()).limit(5000).all()]
            return csv_response("pcirc_photo_summary.csv", ["Uploaded", "Filename", "Type", "Status", "Serial", "Asset", "Site", "Uploader", "Size", "SHA256"], rows)
        if report_type == "missing-photos":
            rows = [[row["asset"].serial_number, row["asset"].product_name, row["asset"].category, row["asset"].site.site_name if row["asset"].site else "", ", ".join(row["missing"])] for row in missing_photo_summary(limit=5000)]
            return csv_response("pcirc_missing_photos.csv", ["Serial", "Asset", "Category", "Site", "Missing Photos"], rows)
        if report_type == "duplicate-photos":
            rows = [[p.created_at, p.original_filename, p.sha256, p.duplicate_of_id, p.asset.serial_number if p.asset else "", p.status] for p in PhotoRecord.query.filter(PhotoRecord.duplicate_of_id.isnot(None)).order_by(PhotoRecord.created_at.desc()).limit(5000).all()]
            return csv_response("pcirc_duplicate_photos.csv", ["Uploaded", "Filename", "SHA256", "Duplicate Of", "Serial", "Status"], rows)
        abort(404)


    @app.route("/reports")
    @login_required
    def reports():
        """Show the enterprise report center and available report exports."""
        stats = {
            "assets": Asset.query.filter(Asset.deleted_at.is_(None)).count(),
            "pm": MaintenanceRecord.query.filter_by(record_type="PM").count(),
            "cm": MaintenanceRecord.query.filter_by(record_type="CM").count(),
            "audit": AuditLog.query.count(),
            "exports": ReportExport.query.count(),
        }
        exports = ReportExport.query.order_by(ReportExport.created_at.desc()).limit(100).all()
        return render_template("reports.html", stats=stats, exports=exports)

    @app.route("/reports/export/<report_type>/<fmt>")
    @login_required
    def report_export(report_type, fmt):
        """Export supported enterprise reports and record the export in audit history."""
        fmt = fmt.lower()
        if fmt not in {"csv", "xlsx", "docx", "pdf"}:
            abort(404)
        report = ReportExport(user_id=current_user.id, report_type=report_type, export_format=fmt, filters_json=json.dumps(dict(request.args)))
        db.session.add(report)
        add_audit("EXPORT", "report", report_type, "format", "", fmt.upper())
        db.session.commit()
        if report_type == "asset-register":
            rows = [[a.id, a.product_name, a.hostname, a.category, a.brand, a.model, a.serial_number, a.site.site_name if a.site else "", a.status] for a in Asset.query.filter(Asset.deleted_at.is_(None)).order_by(Asset.id).all()]
            return csv_response(f"pcirc_asset_register.{fmt if fmt == 'csv' else 'csv'}", ["ID", "Product", "Hostname", "Category", "Brand", "Model", "Serial", "Site", "Status"], rows)
        if report_type == "maintenance-summary":
            rows = [[m.reference_no, m.record_type, m.date_reported, m.date_completed, m.asset.serial_number if m.asset else "", m.technician, m.status, m.issue or m.action_taken or m.remarks or ""] for m in MaintenanceRecord.query.order_by(MaintenanceRecord.date_reported.desc()).all()]
            return csv_response(f"pcirc_maintenance_summary.{fmt if fmt == 'csv' else 'csv'}", ["Reference", "Type", "Reported", "Completed", "Asset Serial", "Technician", "Status", "Details"], rows)
        if report_type == "security-audit":
            rows = [[a.created_at, a.user.username if a.user else "SYSTEM", a.action, a.entity, a.entity_id, a.field_name, a.old_value, a.new_value] for a in AuditLog.query.order_by(AuditLog.id.desc()).limit(5000).all()]
            return csv_response(f"pcirc_security_audit.{fmt if fmt == 'csv' else 'csv'}", ["Created", "User", "Action", "Entity", "Entity ID", "Field", "Old", "New"], rows)
        if report_type == "asset-timeline":
            rows = [[t.created_at, t.asset.serial_number if t.asset else "", t.asset.product_name if t.asset else "", t.event_type, t.title, t.description, t.user.username if t.user else "SYSTEM"] for t in AssetTimeline.query.order_by(AssetTimeline.created_at.desc()).limit(5000).all()]
            return csv_response(f"pcirc_asset_timeline.{fmt if fmt == 'csv' else 'csv'}", ["Created", "Serial", "Product", "Event Type", "Title", "Description", "User"], rows)
        abort(404)

    @app.route("/system-management")
    @login_required
    @superuser_required
    def system_management():
        """Display Superuser-only feature flags and system-management controls."""
        ensure_system_features()
        features = SystemFeature.query.order_by(SystemFeature.feature_group, SystemFeature.feature_name).all()
        return render_template("system_management.html", grouped_features=group_features(features))

    @app.route("/system-management/features/<int:feature_id>/toggle", methods=["POST"])
    @login_required
    @superuser_required
    def system_feature_toggle(feature_id):
        """Enable or disable a PCIRC feature after Superuser password re-authentication."""
        feature = SystemFeature.query.get_or_404(feature_id)
        password = request.form.get("superuser_password", "")
        if not check_password_hash(current_user.password_hash, password):
            flash("Superuser password confirmation failed. Feature was not changed.")
            return redirect(url_for("system_management"))
        old_value = "ENABLED" if feature.enabled else "DISABLED"
        feature.enabled = not feature.enabled
        feature.updated_by = current_user.id
        feature.updated_at = datetime.utcnow()
        new_value = "ENABLED" if feature.enabled else "DISABLED"
        add_audit("UPDATE", "system_feature", feature.id, feature.feature_key, old_value, new_value)
        db.session.commit()
        flash(f"{feature.feature_name} is now {new_value}.")
        return redirect(url_for("system_management"))

    @app.route("/about")
    @login_required
    def about():
        changelog = Path(__file__).with_name("CHANGELOG.md").read_text(encoding="utf-8") if Path(__file__).with_name("CHANGELOG.md").exists() else ""
        release_notes = Path(__file__).with_name("RELEASE_NOTES.md").read_text(encoding="utf-8") if Path(__file__).with_name("RELEASE_NOTES.md").exists() else ""
        return render_template("about.html", app_version=APP_VERSION, changelog=changelog, release_notes=release_notes)



    @app.route("/migration")
    @login_required
    @admin_required
    def migration():
        return render_template("migration.html", status=build_migration_status())

    @app.route("/migration/backup", methods=["POST"])
    @login_required
    @admin_required
    def migration_backup():
        try:
            backup_path = create_database_backup()
            add_audit("BACKUP", "database", "", "backup_file", "", str(backup_path))
            db.session.commit()
            flash(f"Database backup created: {backup_path.name}")
        except Exception as exc:
            flash(f"Backup failed: {exc}")
        return redirect(url_for("migration"))

    @app.route("/migration/apply", methods=["POST"])
    @login_required
    @admin_required
    def migration_apply():
        db.create_all()
        add_audit("MIGRATION", "schema", "", "create_all", "", "Schema checked/created")
        db.session.commit()
        flash("Schema migration check completed.")
        return redirect(url_for("migration"))

    @app.route("/migration/export", methods=["POST"])
    @login_required
    @admin_required
    def migration_export():
        zip_path = build_data_migration_package()
        add_audit("EXPORT", "data_migration", "", "zip", "", str(zip_path))
        db.session.commit()
        return send_file(zip_path, as_attachment=True, download_name=zip_path.name)

    @app.route("/import")
    @login_required
    def import_page():
        return render_template("import.html", result=None)

    @app.route("/import/assets", methods=["POST"])
    @login_required
    def import_assets():
        file = request.files.get("csv")
        if not file:
            flash("No CSV file uploaded")
            return redirect(url_for("import_page"))
        path = Path(app.config["UPLOAD_FOLDER"]) / secure_filename(file.filename)
        file.save(path)
        result = import_extracted_assets_csv(path)
        path.unlink(missing_ok=True)
        add_audit("IMPORT", "assets", "", "csv", "", json.dumps(result))
        db.session.commit()
        return render_template("import.html", result=result)


    @app.route("/import/network-ranges", methods=["POST"])
    @login_required
    def import_network_ranges():
        file = request.files.get("csv")
        if not file:
            flash("No CSV file uploaded")
            return redirect(url_for("import_page"))
        path = Path(app.config["UPLOAD_FOLDER"]) / secure_filename(file.filename)
        file.save(path)
        result = import_network_ranges_csv(path)
        path.unlink(missing_ok=True)
        add_audit("IMPORT", "network_ranges", "", "csv", "", json.dumps(result))
        db.session.commit()
        return render_template("import.html", result=result)

    @app.route("/import/bundled", methods=["POST"])
    @login_required
    @admin_required
    def import_bundled():
        data_dir = Path(__file__).parent / "data"
        assets_result = import_extracted_assets_csv(data_dir / "assets_from_equipment_tables.csv")
        ranges_result = import_network_ranges_csv(data_dir / "network_ranges.csv")
        add_audit("IMPORT", "bundled_data", "", "data", "", json.dumps({"assets": assets_result, "network_ranges": ranges_result}))
        db.session.commit()
        return render_template("import.html", result={"imported": assets_result["imported"] + ranges_result["imported"], "skipped": assets_result["skipped"] + ranges_result["skipped"], "duplicates": assets_result["duplicates"] + ranges_result["duplicates"], "missing_site": assets_result["missing_site"] + ranges_result["missing_site"]})

    @app.route("/audit")
    @login_required
    @admin_required
    def audit():
        ok, broken_id = verify_audit_chain()
        logs = AuditLog.query.order_by(AuditLog.id.desc()).limit(500).all()
        return render_template("audit.html", logs=logs, ok=ok, broken_id=broken_id)

    @app.route("/login-logs")
    @login_required
    @admin_required
    def login_logs():
        logs = LoginLog.query.order_by(LoginLog.id.desc()).limit(500).all()
        return render_template("login_logs.html", logs=logs)

    @app.route("/users", methods=["GET", "POST"])
    @login_required
    @admin_required
    def users():
        """Create users and display the Community Edition RBAC user-management page."""
        if request.method == "POST":
            username = (request.form.get("username") or "").strip()
            password = request.form.get("password") or "password123"
            role = normalize_role(request.form.get("role"))
            status = request.form.get("status") or "ACTIVE"

            if role == PROTECTED_SUPERUSER_ROLE or username.lower() == PROTECTED_SUPERUSER_USERNAME:
                flash("Superuser is a protected built-in account and cannot be created or selected here.")
            elif User.query.filter_by(username=username).first():
                flash("Username already exists")
            else:
                user = User(username=username, password_hash=generate_password_hash(password), role=role, status=status, password_expired=True)
                db.session.add(user)
                db.session.flush()
                add_audit("CREATE", "user", user.id, "username", "", username)
                db.session.commit()
                flash("User created")
        return render_template("users.html", users=User.query.order_by(User.username).all())

    @app.route("/users/<int:user_id>/update", methods=["POST"])
    @login_required
    @admin_required
    def user_update(user_id):
        """Allow Superuser/Admin to modify user role and status, except protected Superuser fields."""
        user = User.query.get_or_404(user_id)

        if is_superuser_account(user):
            flash("Superuser is protected and cannot be modified or disabled.")
            return redirect(url_for("users"))

        new_role = normalize_role(request.form.get("role"))
        new_status = request.form.get("status") or user.status

        if new_role == PROTECTED_SUPERUSER_ROLE:
            flash("Superuser role is protected and not available as an option.")
            return redirect(url_for("users"))

        if user.role != new_role:
            add_audit("UPDATE", "user", user.id, "role", user.role, new_role)
            user.role = new_role
        if user.status != new_status:
            add_audit("UPDATE", "user", user.id, "status", user.status, new_status)
            user.status = new_status

        db.session.commit()
        flash("User details updated")
        return redirect(url_for("users"))

    @app.route("/users/<int:user_id>/reset-password", methods=["POST"])
    @login_required
    @admin_required
    def user_reset_password(user_id):
        """Allow Superuser/Admin to reset a user's password from User Details."""
        user = User.query.get_or_404(user_id)
        new_password = request.form.get("new_password") or "ChangeMe@123"
        policy_error = password_policy_error(new_password)
        if policy_error:
            flash(policy_error)
            return redirect(url_for("users"))
        user.password_hash = generate_password_hash(new_password)
        user.password_expired = True
        add_audit("UPDATE", "user", user.id, "password", "", "RESET_BY_ADMIN_EXPIRED")
        db.session.commit()
        flash(f"Password reset for {user.username}")
        return redirect(url_for("users"))

    @app.route("/users/<int:user_id>/toggle", methods=["POST"])
    @login_required
    @admin_required
    def user_toggle(user_id):
        """Toggle a normal user status while preventing Superuser from being disabled."""
        user = User.query.get_or_404(user_id)
        if is_superuser_account(user):
            flash("Superuser is protected and cannot be disabled.")
            return redirect(url_for("users"))
        old = user.status
        user.status = "INACTIVE" if user.status == "ACTIVE" else "ACTIVE"
        add_audit("UPDATE", "user", user.id, "status", old, user.status)
        db.session.commit()
        return redirect(url_for("users"))


    @app.cli.command("import-kewpa-docs")
    def import_kewpa_docs_command():
        static_root = Path(__file__).parent / "static" / "kewpa_docs"
        known_serials = {a.serial_number for a in Asset.query.all() if a.serial_number}
        imported = matched = created = unmatched = 0
        for pdf_path in sorted(static_root.rglob("*.pdf")):
            rel = pdf_path.relative_to(Path(__file__).parent / "static").as_posix()
            if KewpaDocument.query.filter_by(relative_path=rel).first():
                continue
            folder = pdf_path.parent.name
            filename = pdf_path.name
            serial = infer_serial_from_filename(filename, known_serials)
            asset = Asset.query.filter(func.upper(Asset.serial_number) == serial.upper()).first() if serial else None
            site = asset.site if asset and asset.site else infer_site_from_filename(filename)
            category = KEWPA_CATEGORY_MAP.get(folder, folder.title())
            match_status = "MATCHED" if asset else "UNMATCHED"
            if not asset and site and serial:
                asset = Asset(site_id=site.id, category=category, product_name=category, serial_number=serial, quantity=1, warranty_start=date.today(), priority="Low", product_replace="NO", accs_replace="NO", status="Active")
                db.session.add(asset); db.session.flush()
                match_status = "CREATED_ASSET"; created += 1
            elif asset:
                matched += 1
            else:
                unmatched += 1
            db.session.add(KewpaDocument(asset_id=asset.id if asset else None, site_id=site.id if site else None, category=category, serial_number=serial, original_filename=filename, relative_path=rel, match_status=match_status, source_folder=folder))
            imported += 1
        db.session.commit()
        print({"documents": imported, "matched": matched, "created_assets": created, "unmatched": unmatched})

    @app.cli.command("init-db")
    def init_db_command():
        from scripts.seed import seed_database
        db.drop_all()
        db.create_all()
        seed_database(db, generate_password_hash)
        print(f"PCIRC v{APP_VERSION} DB ready. Default login: superuser/admin/technician/viewer / ChangeMe@123. Password change required.")

    @app.cli.command("import-extracted-data")
    def import_extracted_data_command():
        data_dir = Path(__file__).parent / "data"
        assets_result = import_extracted_assets_csv(data_dir / "assets_from_equipment_tables.csv")
        ranges_result = import_network_ranges_csv(data_dir / "network_ranges.csv")
        db.session.commit()
        print(f"PCIRC v{APP_VERSION} extracted data import complete")
        print("Assets:", assets_result)
        print("Network ranges:", ranges_result)

    return app

@login_manager.user_loader
def load_user(user_id):
    return User.query.get(int(user_id))

app = create_app()

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.getenv("PORT", 5000)), debug=os.getenv("FLASK_DEBUG", "0") == "1")
