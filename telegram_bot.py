# Copyright (c) 2026 Hanafi Mohd Radi. All rights reserved.
# PCIRC - Property & Configuration Inventory Resource Center

"""
PCIRC v1.3.1b
Telegram Integration Module

Purpose:
    Receive photos sent to a Telegram group and automatically store them in
    the PCIRC database together with Zone, Site, Category, Stage, and image path.

    Workflow:
        1. User selects Zone -> Site using Telegram inline buttons.
        2. Session stays active until /end is used.
        3. User uploads photos with captions like:
               ifilter_before
               ups_during
               inet_after
        4. Bot validates the caption and saves the photo filename based on caption.

Author:
    ATSB

Version:
    v1.3.1b
"""

import os
import re
import sqlite3
from datetime import datetime
from pathlib import Path

from dotenv import load_dotenv
from telegram import InlineKeyboardButton, InlineKeyboardMarkup, Update
from telegram.ext import (
    Application,
    CallbackQueryHandler,
    CommandHandler,
    ContextTypes,
    MessageHandler,
    filters,
)

##########################################################################
# Load Environment Variables
##########################################################################

load_dotenv(Path(__file__).parent / ".env")

TOKEN = os.getenv("TELEGRAM_BOT_TOKEN")

PLACEHOLDER_TOKENS = {
    "",
    "TELEGRAM_BOT_TOKEN",
    "PASTE_YOUR_REAL_TELEGRAM_BOT_TOKEN_HERE",
    "YOUR_BOT_TOKEN_HERE",
}

if not TOKEN or TOKEN.strip() in PLACEHOLDER_TOKENS:
    raise RuntimeError(
        "Please edit .env and set TELEGRAM_BOT_TOKEN to your real Telegram Bot Token."
    )

##########################################################################
# Configuration
##########################################################################

DB_PATH = Path("instance") / "pcirc.db"
DB_PATH.parent.mkdir(parents=True, exist_ok=True)

UPLOAD_DIR = Path("uploads") / "telegram"
UPLOAD_DIR.mkdir(parents=True, exist_ok=True)

# PCIRC zone and site list used by Telegram inline buttons.
ZONES_AND_SITES = {
    "HQ": ["SLCK"],
    "Central": [
        "Cyberjaya",
        "Kelana Jaya",
        "Klang",
        "Bangi",
        "Batu",
        "Bandar Tun Razak",
        "Brickfields",
        "Jalan Raja Chulan",
        "Putrajaya",
        "Wangsa Maju",
    ],
    "North": ["Alor Setar", "Ipoh", "Komtar", "Seberang Jaya"],
    "East": ["Kuantan", "Kuala Terengganu"],
    "South": ["Johor Bahru", "Kluang", "Melaka"],
    "Sarawak / Sabah": ["Kuching", "Penampang"],
}

# Allowed photo stages in caption format: category_stage.
ALLOWED_STAGES = {"before", "during", "after"}

# Optional display-name mapping for PCIRC category naming.
CATEGORY_DISPLAY_NAMES = {
    "ifilter": "iFilter",
    "ups": "UPS",
    "inet": "INET",
    "drms": "DRMS",
    "switch": "Switch",
    "firewall": "Firewall",
    "storage": "Storage",
    "ipkvm": "IPKVM",
    "tap": "TAP",
    "aggregator": "Aggregator",
    "inverter": "Inverter",
}

##########################################################################
# Database Functions
##########################################################################


def init_db():
    """
    Create required Telegram intake tables if they do not already exist.

    The telegram_photos table stores every uploaded photo. The
    telegram_intake_sessions table stores the active Zone/Site per Telegram
    user so the session stays active until /end, even after bot restart.
    """

    conn = sqlite3.connect(DB_PATH)

    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS telegram_photos (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            message_id INTEGER,
            telegram_user_id INTEGER,
            sender_name TEXT,
            chat_name TEXT,
            zone TEXT,
            site_name TEXT,
            caption TEXT,
            caption_raw TEXT,
            category TEXT,
            stage TEXT,
            file_path TEXT,
            received_at TEXT DEFAULT CURRENT_TIMESTAMP,
            status TEXT DEFAULT 'NEW'
        )
        """
    )

    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS telegram_intake_sessions (
            telegram_user_id INTEGER PRIMARY KEY,
            sender_name TEXT,
            zone TEXT NOT NULL,
            site_name TEXT NOT NULL,
            updated_at TEXT DEFAULT CURRENT_TIMESTAMP
        )
        """
    )

    ensure_photo_columns(conn)

    conn.commit()
    conn.close()


def ensure_photo_columns(conn):
    """
    Add missing columns safely for older PCIRC databases.

    Parameters
    ----------
    conn : sqlite3.Connection
        Active SQLite connection.
    """

    existing_columns = {
        row[1] for row in conn.execute("PRAGMA table_info(telegram_photos)").fetchall()
    }

    required_columns = {
        "telegram_user_id": "INTEGER",
        "zone": "TEXT",
        "site_name": "TEXT",
        "caption_raw": "TEXT",
        "category": "TEXT",
        "stage": "TEXT",
    }

    for column_name, column_type in required_columns.items():
        if column_name not in existing_columns:
            conn.execute(
                f"ALTER TABLE telegram_photos ADD COLUMN {column_name} {column_type}"
            )


def save_session(telegram_user_id, sender_name, zone, site_name):
    """
    Save or update the active intake session for one Telegram user.

    Parameters
    ----------
    telegram_user_id : int
        Telegram sender user ID.

    sender_name : str
        Telegram sender display name.

    zone : str
        Selected PCIRC zone.

    site_name : str
        Selected PCIRC site name.
    """

    init_db()

    conn = sqlite3.connect(DB_PATH)
    conn.execute(
        """
        INSERT INTO telegram_intake_sessions
        (telegram_user_id, sender_name, zone, site_name, updated_at)
        VALUES (?, ?, ?, ?, CURRENT_TIMESTAMP)
        ON CONFLICT(telegram_user_id) DO UPDATE SET
            sender_name = excluded.sender_name,
            zone = excluded.zone,
            site_name = excluded.site_name,
            updated_at = CURRENT_TIMESTAMP
        """,
        (telegram_user_id, sender_name, zone, site_name),
    )
    conn.commit()
    conn.close()


def get_session(telegram_user_id):
    """
    Retrieve the active intake session for one Telegram user.

    Parameters
    ----------
    telegram_user_id : int
        Telegram sender user ID.

    Returns
    -------
    dict | None
        Session dictionary containing zone and site_name, or None.
    """

    init_db()

    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    row = conn.execute(
        """
        SELECT zone, site_name
        FROM telegram_intake_sessions
        WHERE telegram_user_id = ?
        """,
        (telegram_user_id,),
    ).fetchone()
    conn.close()

    if not row:
        return None

    return {"zone": row["zone"], "site_name": row["site_name"]}


def delete_session(telegram_user_id):
    """
    End the active intake session for one Telegram user.

    Parameters
    ----------
    telegram_user_id : int
        Telegram sender user ID.
    """

    init_db()

    conn = sqlite3.connect(DB_PATH)
    conn.execute(
        "DELETE FROM telegram_intake_sessions WHERE telegram_user_id = ?",
        (telegram_user_id,),
    )
    conn.commit()
    conn.close()


def count_session_photos(telegram_user_id, zone, site_name):
    """
    Count uploaded photos for the user's current Zone/Site session.

    Parameters
    ----------
    telegram_user_id : int
        Telegram sender user ID.

    zone : str
        Active PCIRC zone.

    site_name : str
        Active PCIRC site name.

    Returns
    -------
    int
        Number of photos uploaded for the active session.
    """

    init_db()

    conn = sqlite3.connect(DB_PATH)
    count = conn.execute(
        """
        SELECT COUNT(*)
        FROM telegram_photos
        WHERE telegram_user_id = ?
          AND zone = ?
          AND site_name = ?
        """,
        (telegram_user_id, zone, site_name),
    ).fetchone()[0]
    conn.close()

    return count


def save_to_db(
    message_id,
    telegram_user_id,
    sender_name,
    chat_name,
    zone,
    site_name,
    caption,
    caption_raw,
    category,
    stage,
    file_path,
):
    """
    Save Telegram photo information into SQLite.

    Parameters
    ----------
    message_id : int
        Telegram message ID.

    telegram_user_id : int
        Telegram sender user ID.

    sender_name : str
        Telegram sender display name.

    chat_name : str
        Telegram group name.

    zone : str
        Selected PCIRC zone.

    site_name : str
        Selected PCIRC site name.

    caption : str
        Normalized caption, for example ifilter_before.

    caption_raw : str
        Original Telegram caption typed by user.

    category : str
        Parsed PCIRC category.

    stage : str
        Parsed photo stage: Before, During, or After.

    file_path : str
        Saved image location.
    """

    init_db()

    conn = sqlite3.connect(DB_PATH)
    conn.execute(
        """
        INSERT INTO telegram_photos
        (
            message_id,
            telegram_user_id,
            sender_name,
            chat_name,
            zone,
            site_name,
            caption,
            caption_raw,
            category,
            stage,
            file_path,
            status
        )
        VALUES
        (
            ?,?,?,?,?,?,?,?,?,?,?, 'NEW'
        )
        """,
        (
            message_id,
            telegram_user_id,
            sender_name,
            chat_name,
            zone,
            site_name,
            caption,
            caption_raw,
            category,
            stage,
            file_path,
        ),
    )
    conn.commit()
    conn.close()

##########################################################################
# Caption and Filename Functions
##########################################################################


def parse_caption(caption_raw):
    """
    Parse and validate Telegram photo caption.

    Accepted format:
        category_stage

    Examples:
        ifilter_before
        ups_during
        Inet_after

    Parameters
    ----------
    caption_raw : str
        Original caption typed by Telegram user.

    Returns
    -------
    tuple[bool, dict | str]
        If valid: (True, parsed_caption_dictionary)
        If invalid: (False, error_message)
    """

    if not caption_raw or not caption_raw.strip():
        return False, "Photo caption is required."

    normalized = caption_raw.strip().lower().replace("-", "_").replace(" ", "_")

    if not re.fullmatch(r"[a-z0-9]+_[a-z]+", normalized):
        return False, "Caption must use format: category_stage"

    category_key, stage_key = normalized.rsplit("_", 1)

    if stage_key not in ALLOWED_STAGES:
        return False, "Stage must be only: before, during, or after."

    category_display = CATEGORY_DISPLAY_NAMES.get(category_key, category_key.upper())
    stage_display = stage_key.capitalize()

    return True, {
        "caption": f"{category_key}_{stage_key}",
        "category": category_display,
        "stage": stage_display,
    }


def safe_filename_part(value):
    """
    Convert text into a safe filename part.

    Parameters
    ----------
    value : str
        Text to be used inside a file name.

    Returns
    -------
    str
        Safe filename text using lowercase letters, numbers, dash, and underscore.
    """

    cleaned = value.strip().lower().replace("/", "-").replace(" ", "_")
    cleaned = re.sub(r"[^a-z0-9_-]+", "", cleaned)
    return cleaned or "unknown"


def build_photo_filename(zone, site_name, caption, message_id):
    """
    Build a human-readable photo filename based on Zone, Site, and caption.

    Format:
        zone_site_caption_YYYYMMDD_HHMMSS_messageid.jpg

    The timestamp and message ID prevent overwrite when many photos use the
    same caption, for example multiple switch_during photos.

    Parameters
    ----------
    zone : str
        Selected PCIRC zone.

    site_name : str
        Selected PCIRC site name.

    caption : str
        Normalized caption, for example ifilter_before.

    message_id : int
        Telegram message ID.

    Returns
    -------
    str
        Safe JPG filename.
    """

    zone_part = safe_filename_part(zone)
    site_part = safe_filename_part(site_name)
    caption_part = safe_filename_part(caption)
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")

    return f"{zone_part}_{site_part}_{caption_part}_{timestamp}_{message_id}.jpg"


def build_upload_path(zone, site_name, filename):
    """
    Build the final upload path using Zone and Site folders.

    Folder format:
        uploads/telegram/<zone>/<site>/<filename>

    Parameters
    ----------
    zone : str
        Selected PCIRC zone.

    site_name : str
        Selected PCIRC site name.

    filename : str
        Safe image filename.

    Returns
    -------
    pathlib.Path
        Full save path for the Telegram photo.
    """

    zone_folder = safe_filename_part(zone)
    site_folder = safe_filename_part(site_name)
    folder_path = UPLOAD_DIR / zone_folder / site_folder
    folder_path.mkdir(parents=True, exist_ok=True)

    return folder_path / filename

##########################################################################
# Telegram Menu Functions
##########################################################################


def build_zone_keyboard():
    """
    Build inline keyboard buttons for PCIRC zone selection.

    Returns
    -------
    InlineKeyboardMarkup
        Telegram inline keyboard containing all available zones.
    """

    keyboard = [
        [InlineKeyboardButton(zone, callback_data=f"zone:{zone}")]
        for zone in ZONES_AND_SITES.keys()
    ]
    return InlineKeyboardMarkup(keyboard)


def build_site_keyboard(zone):
    """
    Build inline keyboard buttons for site selection under one zone.

    Parameters
    ----------
    zone : str
        Selected PCIRC zone.

    Returns
    -------
    InlineKeyboardMarkup
        Telegram inline keyboard containing sites and a back button.
    """

    sites = ZONES_AND_SITES.get(zone, [])
    keyboard = [
        [InlineKeyboardButton(site, callback_data=f"site:{zone}:{site}")]
        for site in sites
    ]
    keyboard.append([InlineKeyboardButton("⬅ Back to Zone", callback_data="back:zones")])
    return InlineKeyboardMarkup(keyboard)

##########################################################################
# Telegram Command Handlers
##########################################################################


async def start(update: Update, context: ContextTypes.DEFAULT_TYPE):
    """
    Show the PCIRC photo intake menu when the user sends /start.

    The user must select Zone first, then Site Name. The selected session stays
    active until /end is used.
    """

    await update.message.reply_text(
        "PCIRC Photo Intake\n\nPlease select zone:",
        reply_markup=build_zone_keyboard(),
    )


async def intake(update: Update, context: ContextTypes.DEFAULT_TYPE):
    """
    Show the PCIRC photo intake menu when the user sends /intake.

    This command is useful inside Telegram groups after the bot is added.
    """

    await start(update, context)


async def zone_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    """
    Allow user to change Zone and then select Site again.
    """

    await start(update, context)


async def site_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    """
    Allow user to change Site inside the currently active Zone.
    """

    user = update.effective_user
    session = get_session(user.id) if user else None

    if not session:
        await update.message.reply_text(
            "No active zone selected. Send /intake to select Zone -> Site."
        )
        return

    await update.message.reply_text(
        f"Current Zone: {session['zone']}\n\nPlease select new site:",
        reply_markup=build_site_keyboard(session["zone"]),
    )


async def status(update: Update, context: ContextTypes.DEFAULT_TYPE):
    """
    Display the current active intake session and uploaded photo count.
    """

    user = update.effective_user
    session = get_session(user.id) if user else None

    if not session:
        await update.message.reply_text(
            "No active intake session. Send /intake to select Zone -> Site."
        )
        return

    total_photos = count_session_photos(
        user.id,
        session["zone"],
        session["site_name"],
    )

    await update.message.reply_text(
        "Current PCIRC Intake Session\n\n"
        f"Zone: {session['zone']}\n"
        f"Site: {session['site_name']}\n"
        f"Photos uploaded: {total_photos}\n\n"
        "Use /end to close this session."
    )


async def end_session(update: Update, context: ContextTypes.DEFAULT_TYPE):
    """
    End the current user's active intake session.
    """

    user = update.effective_user

    if user:
        delete_session(user.id)

    await update.message.reply_text(
        "PCIRC intake session ended.\n\nNo site is currently selected. Use /start to begin again."
    )


async def selected(update: Update, context: ContextTypes.DEFAULT_TYPE):
    """
    Backward-compatible alias for /status.
    """

    await status(update, context)


async def reset_selection(update: Update, context: ContextTypes.DEFAULT_TYPE):
    """
    Backward-compatible alias for /end.
    """

    await end_session(update, context)

##########################################################################
# Telegram Button Handler
##########################################################################


async def handle_button(update: Update, context: ContextTypes.DEFAULT_TYPE):
    """
    Handle all Telegram inline button actions.

    Supported actions:
        zone:<zone_name>
        site:<zone_name>:<site_name>
        back:zones
    """

    query = update.callback_query
    await query.answer()

    data = query.data
    user = update.effective_user
    sender_name = user.full_name if user else "Unknown Sender"
    telegram_user_id = user.id if user else 0

    if data.startswith("zone:"):
        zone = data.replace("zone:", "", 1)
        context.user_data["zone"] = zone
        context.user_data.pop("site_name", None)

        await query.edit_message_text(
            f"Zone selected: {zone}\n\nPlease select site name:",
            reply_markup=build_site_keyboard(zone),
        )
        return

    if data.startswith("site:"):
        _, zone, site_name = data.split(":", 2)
        context.user_data["zone"] = zone
        context.user_data["site_name"] = site_name
        save_session(telegram_user_id, sender_name, zone, site_name)

        await query.edit_message_text(
            "PCIRC site selected.\n\n"
            f"Zone: {zone}\n"
            f"Site: {site_name}\n\n"
            "Now upload photo with caption format:\n"
            "category_before / category_during / category_after\n\n"
            "Examples:\n"
            "ifilter_before\n"
            "ups_during\n"
            "inet_after\n\n"
            "Session stays active until /end."
        )
        return

    if data == "back:zones":
        context.user_data.pop("site_name", None)

        await query.edit_message_text(
            "PCIRC Photo Intake\n\nPlease select zone:",
            reply_markup=build_zone_keyboard(),
        )
        return

##########################################################################
# Telegram Photo Handler
##########################################################################


async def receive_photo(update: Update, context: ContextTypes.DEFAULT_TYPE):
    """
    Trigger automatically whenever a photo is uploaded into Telegram.

    The handler validates the required caption format, downloads the highest
    resolution photo, saves the filename based on the caption, and stores all
    metadata into SQLite.
    """

    message = update.message
    user = update.effective_user

    if not message or not message.photo:
        return

    if not user:
        await message.reply_text("Cannot detect Telegram user. Please try again.")
        return

    session = get_session(user.id)

    if not session:
        await message.reply_text(
            "Please select Zone -> Site before uploading photo.\n\nSend /intake to start."
        )
        return

    is_valid_caption, caption_result = parse_caption(message.caption or "")

    if not is_valid_caption:
        await message.reply_text(
            "Invalid photo caption.\n\n"
            f"Reason: {caption_result}\n\n"
            "Use format:\n"
            "category_before\n"
            "category_during\n"
            "category_after\n\n"
            "Examples:\n"
            "ifilter_before\n"
            "ups_during\n"
            "inet_after"
        )
        return

    zone = session["zone"]
    site_name = session["site_name"]
    caption = caption_result["caption"]
    category = caption_result["category"]
    stage = caption_result["stage"]

    # Get highest resolution photo from Telegram.
    photo = message.photo[-1]

    try:
        # Download the selected photo from Telegram server.
        telegram_file = await context.bot.get_file(photo.file_id)

        # Save filename based on the validated caption and organize by Zone/Site folders.
        filename = build_photo_filename(zone, site_name, caption, message.message_id)
        save_path = build_upload_path(zone, site_name, filename)

        await telegram_file.download_to_drive(save_path)

        # Save metadata into PCIRC database.
        save_to_db(
            message.message_id,
            user.id,
            user.full_name,
            update.effective_chat.title or "Private Chat",
            zone,
            site_name,
            caption,
            message.caption or "",
            category,
            stage,
            str(save_path),
        )

        await message.reply_text(
            "Photo saved to PCIRC.\n\n"
            f"Zone: {zone}\n"
            f"Site: {site_name}\n"
            f"Category: {category}\n"
            f"Stage: {stage}\n"
            f"Filename: {filename}\n"
            "Status: NEW"
        )
    except Exception as e:
        await message.reply_text(f"Error saving photo: {str(e)}")
        return

    print("------------------------------------")
    print("New Telegram Photo")
    print("------------------------------------")
    print("Sender  :", user.full_name)
    print("Group   :", update.effective_chat.title)
    print("Zone    :", zone)
    print("Site    :", site_name)
    print("Caption :", caption)
    print("Category:", category)
    print("Stage   :", stage)
    print("Saved   :", save_path)
    print("------------------------------------")

##########################################################################
# Main Program
##########################################################################


def main():
    """
    Start Telegram Bot.

    Registers command, button, and photo handlers before polling Telegram.
    """

    init_db()

    app = Application.builder().token(TOKEN).build()

    # Register command handlers for the Telegram bot menu flow.
    app.add_handler(CommandHandler("start", start))
    app.add_handler(CommandHandler("intake", intake))
    app.add_handler(CommandHandler("zone", zone_command))
    app.add_handler(CommandHandler("site", site_command))
    app.add_handler(CommandHandler("status", status))
    app.add_handler(CommandHandler("end", end_session))

    # Keep older commands working.
    app.add_handler(CommandHandler("selected", selected))
    app.add_handler(CommandHandler("reset", reset_selection))

    # Register inline button handler for Zone -> Site selection.
    app.add_handler(CallbackQueryHandler(handle_button))

    # Listen for photo uploads only.
    app.add_handler(MessageHandler(filters.PHOTO, receive_photo))

    print("====================================")
    print(" PCIRC v1.3.1b Telegram Photo Intake Started ")
    print(" Commands: /intake /status /zone /site /end ")
    print("====================================")

    app.run_polling()

##########################################################################
# Entry Point
##########################################################################


if __name__ == "__main__":
    main()
