import fcntl
import hashlib
import hmac
import json
import os
import math
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
import threading
import unicodedata
from contextlib import contextmanager
from datetime import datetime
from typing import NamedTuple
from urllib.parse import urlparse, urljoin

from authlib.integrations.flask_client import OAuth
from flask import (
    Flask,
    abort,
    render_template,
    request,
    redirect,
    url_for,
    send_from_directory,
    flash,
    jsonify,
    session,
)
from flask_login import (
    LoginManager,
    UserMixin,
    login_user,
    logout_user,
    login_required,
    current_user,
)
from flask_sqlalchemy import SQLAlchemy
from flask_wtf import FlaskForm
from flask_wtf.csrf import CSRFProtect
from itsdangerous import BadSignature, URLSafeTimedSerializer
from markupsafe import Markup
from sqlalchemy import func, inspect, text
from sqlalchemy.dialects.sqlite import insert
from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from wtforms import StringField, PasswordField, SelectField, SubmitField
from wtforms.validators import DataRequired, Optional
from flask_paginate import Pagination
from werkzeug.middleware.proxy_fix import ProxyFix
from werkzeug.security import generate_password_hash, check_password_hash

UPLOAD_FOLDER = "library"
APP_USER = os.environ.get("DOCKER_PDF_SERVER_USER", "admin")
APP_PASSWORD = os.environ.get("DOCKER_PDF_SERVER_PASSWORD", "password")
ALLOWED_EXTENSIONS = {"pdf", "epub"}
ROLES = [("reader", "Reader"), ("admin", "Admin"), ("maintainer", "Maintainer")]
SORT_OPTIONS = [
    ("newest", "Newest first"),
    ("oldest", "Oldest first"),
    ("name_asc", "Name A–Z"),
    ("name_desc", "Name Z–A"),
    ("recent", "Recently opened"),
    ("size_desc", "Largest first"),
    ("size_asc", "Smallest first"),
]
SORT_DEFAULT = "newest"
# Books shown in the "Recently opened" row.
RECENT_COUNT = 6
# How long opening a book may wait for a busy database to record it (ms).
HISTORY_TIMEOUT_MS = 500
# Failed logins before a DB user is locked; 0 disables lockout. Admin-editable.
LOGIN_LOCKOUT_DEFAULT = 5
# The built-in admin is never locked, so guesses at its password are slowed down
# instead: failures allowed per window (seconds), for one client address and for
# one direct connection. The second limit covers forged X-Forwarded-For headers.
ADMIN_LOGIN_WINDOW = 300
ADMIN_LOGIN_CLIENT_LIMIT = 10
ADMIN_LOGIN_PEER_LIMIT = 100
# A browser the built-in admin has signed in on gets this cookie. Its failures are
# counted on their own, so other people's guesses can't keep the admin out of it.
ADMIN_DEVICE_COOKIE = "admin_device"
ADMIN_DEVICE_MAX_AGE = 365 * 24 * 3600
# Longest file name most file systems allow, in bytes.
MAX_NAME_BYTES = 255

# Largest request body, except for uploads by users who may upload.
MAX_REQUEST_BYTES = 1024 * 1024
# Folders in the library where uploads are prepared, and the age (seconds) at
# which one must be left over from a crash.
STAGING_PREFIX = ".upload-"
STAGING_MAX_AGE = 24 * 3600


def _env_int(name, default):
    """A whole number of at least 1 from the environment."""
    try:
        return max(1, int(os.environ.get(name, default)))
    except ValueError:
        return default


# Reject uploads larger than this (MB).
MAX_UPLOAD_MB = _env_int("DOCKER_PDF_SERVER_MAX_UPLOAD_MB", 512)
# Give up on converting an EPUB after this long (seconds).
EPUB_TIMEOUT = _env_int("DOCKER_PDF_SERVER_EPUB_TIMEOUT", 600)
# How long an upload waits for another EPUB's conversion before it is refused
# (seconds). Waiting uploads use up connections other requests need.
EPUB_QUEUE_TIMEOUT = 10
# Give up on rendering a thumbnail after this long (seconds).
THUMBNAIL_TIMEOUT = 30


def _env_bool(name, default=False):
    value = os.environ.get(name)
    if value is None:
        return default
    return value.strip().lower() in ("1", "true", "yes", "on")


# Strict mode turns the insecure-default warnings below into hard startup
# failures (unset secret key, default admin password).
STRICT_MODE = _env_bool("DOCKER_PDF_SERVER_STRICT")


# ── OIDC (optional) ──────────────────────────────────────────────────────────
# Enabled when client ID, secret and issuer are all set.
OIDC_CLIENT_ID = os.environ.get("OIDC_CLIENT_ID")
OIDC_CLIENT_SECRET = os.environ.get("OIDC_CLIENT_SECRET")
OIDC_ISSUER = os.environ.get("OIDC_ISSUER")
OIDC_REDIRECT_URI = os.environ.get("OIDC_REDIRECT_URI")  # default: <app>/login/oidc/callback
OIDC_SCOPES = os.environ.get("OIDC_SCOPES", "openid email profile")
OIDC_PROVIDER_NAME = os.environ.get("OIDC_PROVIDER_NAME", "SSO")
OIDC_AUTO_CREATE_USERS = _env_bool("OIDC_AUTO_CREATE_USERS")
OIDC_USERNAME_CLAIM = os.environ.get("OIDC_USERNAME_CLAIM", "preferred_username")
OIDC_EMAIL_CLAIM = os.environ.get("OIDC_EMAIL_CLAIM", "email")
OIDC_NAME_CLAIM = os.environ.get("OIDC_NAME_CLAIM", "name")
OIDC_ENABLED = bool(OIDC_CLIENT_ID and OIDC_CLIENT_SECRET and OIDC_ISSUER)

app = Flask(__name__)
app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1, x_prefix=1)


def _resolve_secret_key():
    """Return the configured secret key, or generate and persist one.

    When DOCKER_PDF_SERVER_KEY is unset we write a random key to the instance
    folder so it stays stable across restarts and is shared by every gunicorn.
    """
    configured = os.environ.get("DOCKER_PDF_SERVER_KEY")
    if configured:
        return configured
    if STRICT_MODE:
        raise RuntimeError(
            "DOCKER_PDF_SERVER_KEY must be set when DOCKER_PDF_SERVER_STRICT is enabled."
        )
    os.makedirs(app.instance_path, exist_ok=True)
    key_path = os.path.join(app.instance_path, "secret_key")
    with open(key_path + ".lock", "a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        try:
            with open(key_path) as f:
                existing = f.read().strip()
            if existing:
                return existing
        except OSError:
            pass
        key = secrets.token_urlsafe(48)
        with open(key_path, "w") as f:
            f.write(key)
        try:
            os.chmod(key_path, 0o600)
        except OSError:
            pass
        app.logger.warning(
            "DOCKER_PDF_SERVER_KEY is not set; generated a persistent random key "
            "at %s. Set the env var to manage it yourself.", key_path
        )
        return key


app.config["UPLOAD_FOLDER"] = UPLOAD_FOLDER
app.config["SQLALCHEMY_DATABASE_URI"] = "sqlite:///users.db"
app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False
app.config["SECRET_KEY"] = _resolve_secret_key()
app.config["MAX_CONTENT_LENGTH"] = MAX_UPLOAD_MB * 1024 * 1024
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
# Off by default so plain-HTTP LAN deployments keep working; enable behind HTTPS.
app.config["SESSION_COOKIE_SECURE"] = _env_bool("SESSION_COOKIE_SECURE")
# Tokens last as long as the session, so a library tab left open still works.
app.config["WTF_CSRF_TIME_LIMIT"] = None


@app.before_request
def limit_request_size():
    """Only accept large bodies from users who may upload.

    Must be registered before CSRFProtect, which reads the whole body."""
    if request.endpoint == "upload_file":
        if not current_user.is_authenticated:
            return redirect(url_for("login"))
        if current_user.role in ["admin", "maintainer"]:
            return None  # MAX_CONTENT_LENGTH applies
    request.max_content_length = MAX_REQUEST_BYTES
    return None


csrf = CSRFProtect(app)
db = SQLAlchemy(app)
login_manager = LoginManager(app)
login_manager.login_view = "login"
login_manager.login_message = None

oauth = OAuth(app)
if OIDC_ENABLED:
    oauth.register(
        "oidc",
        client_id=OIDC_CLIENT_ID,
        client_secret=OIDC_CLIENT_SECRET,
        server_metadata_url=OIDC_ISSUER.rstrip("/") + "/.well-known/openid-configuration",
        client_kwargs={"scope": OIDC_SCOPES},
    )


class EnvAdminUser(UserMixin):
    """Represents the env-var-configured admin; not stored in the DB."""
    id = 0

    @property
    def username(self):
        return APP_USER

    role = "admin"

    def get_id(self):
        # Tied to the credentials, so changing them ends existing sessions.
        digest = hmac.new(
            app.config["SECRET_KEY"].encode(),
            json.dumps([APP_USER, APP_PASSWORD]).encode(),
            hashlib.sha256,
        ).hexdigest()
        return f"0:{digest}"


class User(UserMixin, db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False)
    password_hash = db.Column(db.String(128), nullable=False)
    role = db.Column(db.String(20), nullable=False)
    email = db.Column(db.String(255))
    name = db.Column(db.String(255))
    oidc_sub = db.Column(db.String(255), unique=True)
    failed_logins = db.Column(db.Integer, nullable=False, default=0)
    locked = db.Column(db.Boolean, nullable=False, default=False)
    # Part of the session cookie, because SQLite can give a deleted user's ID to
    # a new account: without it the old session would sign in as that account.
    session_token = db.Column(db.String(64), default=lambda: secrets.token_hex(16))

    def get_id(self):
        return f"{self.id}:{self.session_token}"

    def set_password(self, password):
        self.password_hash = generate_password_hash(password)

    def check_password(self, password):
        return check_password_hash(self.password_hash, password)


class Setting(db.Model):
    """Admin-editable key/value config, persisted so every worker agrees."""
    key = db.Column(db.String(64), primary_key=True)
    value = db.Column(db.String(255))


# user_id in the next three tables is not a foreign key: the env-var admin is
# user 0 and has no row in the user table.
class UserPreference(db.Model):
    user_id = db.Column(db.Integer, primary_key=True, autoincrement=False)
    sort = db.Column(db.String(20))


class ReadingHistory(db.Model):
    """When each user last opened each book, and the page they were on."""
    user_id = db.Column(db.Integer, primary_key=True, autoincrement=False)
    filename = db.Column(db.String(255), primary_key=True)
    opened_at = db.Column(db.Float, nullable=False)
    page = db.Column(db.Integer)  # unset until opened in the built-in reader
    pages = db.Column(db.Integer)


class Favourite(db.Model):
    user_id = db.Column(db.Integer, primary_key=True, autoincrement=False)
    filename = db.Column(db.String(255), primary_key=True)


class BookAdded(db.Model):
    """When each book was first seen in the library."""
    filename = db.Column(db.String(255), primary_key=True)
    added_at = db.Column(db.Float, nullable=False)


def get_max_failed_logins():
    row = db.session.get(Setting, "max_failed_logins")
    try:
        return int(row.value)
    except (AttributeError, TypeError, ValueError):
        return LOGIN_LOCKOUT_DEFAULT


def set_max_failed_logins(value):
    row = db.session.get(Setting, "max_failed_logins")
    if row is None:
        row = Setting(key="max_failed_logins")
        db.session.add(row)
    row.value = str(value)
    db.session.commit()


class LoginForm(FlaskForm):
    username = StringField("Username", validators=[DataRequired()])
    password = PasswordField("Password", validators=[DataRequired()])
    submit = SubmitField("Log in")


class UserForm(FlaskForm):
    username = StringField("Username", validators=[DataRequired()])
    password = PasswordField("Password", validators=[DataRequired()])
    email = StringField("Email", validators=[Optional()])
    role = SelectField("Role", choices=ROLES, validators=[DataRequired()])
    submit = SubmitField("Add User")


@login_manager.user_loader
def load_user(user_id):
    if user_id.startswith("0:"):
        admin_user = EnvAdminUser()
        valid = secrets.compare_digest(user_id.encode(), admin_user.get_id().encode())
        return admin_user if valid else None
    row_id, _, token = user_id.partition(":")
    if not (row_id.isdecimal() and token):
        return None  # session from before tokens were added
    user = db.session.get(User, int(row_id))
    if user and user.session_token and secrets.compare_digest(
        token.encode(), user.session_token.encode()
    ):
        return user
    return None


def allowed_file(filename):
    return "." in filename and filename.rsplit(".", 1)[1].lower() in ALLOWED_EXTENSIONS


def safe_name(filename):
    """True if filename is a plain, non-hidden name inside the library folder."""
    return (
        bool(filename)
        and not filename.startswith(".")
        and not any(c in filename for c in ("/", "\\", "\0"))
    )


def is_pdf(filename):
    return filename.lower().endswith(".pdf")


def library_name(filename):
    """Name an upload is stored under: always with a lowercase .pdf. EPUBs land
    as their converted PDF."""
    return filename.rsplit(".", 1)[0] + ".pdf"


def upload_target(filename):
    """Name an upload is stored under. A book that differs only in the case of
    its extension, such as "Book.PDF", is replaced under the name it has."""
    name = library_name(filename)
    same_title = [
        other for other in os.listdir(app.config["UPLOAD_FOLDER"])
        if is_pdf(other) and display_title(other) == display_title(name)
    ]
    return name if name in same_title or not same_title else min(same_title)


def is_thumbnail(filename):
    """True if filename is what a book's thumbnail would be called."""
    return safe_name(filename) and filename.endswith((".jpg", ".png")) and is_pdf(filename[:-4])


def remove_thumbnails(filename):
    for thumb_ext in (".jpg", ".png"):
        thumbnail_path = os.path.join(app.config["UPLOAD_FOLDER"], filename + thumb_ext)
        if os.path.exists(thumbnail_path):
            os.remove(thumbnail_path)


def requested_per_page():
    """per_page from the URL, else the value the browser last computed (cookie)."""
    per_page = request.args.get("per_page", type=int) or request.cookies.get("per_page", type=int) or 12
    return max(4, min(120, per_page))


def requested_sort():
    """Sort order from the URL, else the one saved for this account."""
    valid = {value for value, _ in SORT_OPTIONS}
    choice = request.args.get("sort")
    if choice in valid:
        return choice
    preference = db.session.get(UserPreference, current_user.id)
    if preference and preference.sort in valid:
        return preference.sort
    return SORT_DEFAULT


def record_opened(filename, page=None, pages=None):
    """Remember that the current user opened a book, and the page they are on if
    known. Never blocks reading it."""
    key = {"user_id": current_user.id, "filename": filename}
    try:
        values = {"opened_at": time.time()}
        if page is not None:
            values.update(page=page, pages=pages)
        with db.engine.connect() as conn:
            conn.execute(text(f"PRAGMA busy_timeout = {HISTORY_TIMEOUT_MS}"))
            try:
                conn.execute(
                    insert(ReadingHistory)
                    .values(**key, **values)
                    .on_conflict_do_update(index_elements=list(key), set_=values)
                )
                conn.commit()
            finally:
                conn.rollback()
                # The connection goes back to the pool; restore SQLite's default.
                conn.execute(text("PRAGMA busy_timeout = 5000"))
    except SQLAlchemyError:
        app.logger.exception("Could not record reading history")


def reading_history():
    """{filename: ReadingHistory} for the current user."""
    return {row.filename: row for row in ReadingHistory.query.filter_by(user_id=current_user.id)}


def favourite_names():
    """Filenames the current user has marked as favourites."""
    return {row.filename for row in Favourite.query.filter_by(user_id=current_user.id)}


def in_library(filename):
    """True if filename is a book in the library folder."""
    return (
        safe_name(filename)
        and is_pdf(filename)
        and os.path.isfile(os.path.join(app.config["UPLOAD_FOLDER"], filename))
    )


def forget_pages(filename):
    """Drop everyone's saved page in a book whose content was replaced."""
    try:
        ReadingHistory.query.filter_by(filename=filename).update({"page": None, "pages": None})
        db.session.commit()
    except SQLAlchemyError:
        db.session.rollback()
        app.logger.exception("Could not reset the saved pages of a replaced book")


def fold(text):
    """Text without case or accents, for sorting and searching."""
    decomposed = unicodedata.normalize("NFKD", text)
    return "".join(c for c in decomposed if not unicodedata.combining(c)).casefold()


def search_key(text):
    """fold(), with each run of spaces, underscores and dashes as one space."""
    return re.sub(r"[\s_\-–—]+", " ", fold(text))


def matching_books(books, query):
    """Books whose title contains query. The extension isn't part of the title,
    but a full filename still finds its book."""
    query = re.sub(r"(?<=.)\.pdf$", "", query, flags=re.IGNORECASE)
    wanted = search_key(query).strip()
    if not wanted:  # only separators, e.g. "_": match them literally
        return [book for book in books if query in display_title(book.name)]
    return [book for book in books if wanted in search_key(display_title(book.name))]


def natural_key(text):
    """Sort key that ignores case, accents, separators, leading punctuation and a
    leading article, and compares digit runs as numbers: "Vol_2" < "Vol3" <
    "Vol 10", "Éclair" sorts under E and "“The Hobbit”" under H."""
    plain = re.sub(r"^[\W_]+", "", fold(text))
    # Not an article when a dash follows, as in "A - Z of Birds".
    plain = re.sub(r"^(?:the|an|a)[\s_]+(?![\s_\-–—])[\W_]*(?=[^\W_])", "", plain)
    # Tag each token so numbers and words never get compared with each other.
    return [
        (0, int(token), "") if token.isdecimal() else (1, 0, token)
        for token in re.findall(r"\d+|[^\d\s_\-–—]+", plain)
    ]


def index_letter(filename):
    """Jump-bar heading for a book: A–Z, "#" (digits, symbols) or "Other".

    Derived from the sort key, so each heading is one unbroken run of books."""
    key = natural_key(display_title(filename))
    if not key or key[0][0] == 0:
        return "#"
    first = key[0][2][0]
    if first < "a":
        return "#"
    return first.upper() if first <= "z" else "Other"


def clamped_page(last_page):
    """Page number from the URL, limited to the pages that exist."""
    return max(1, min(last_page, request.args.get("page", 1, type=int)))


@app.template_filter("display_title")
def display_title(filename):
    """Filename as shown to users: without its extension."""
    return os.path.splitext(filename)[0]


@app.template_filter("short_date")
def short_date(timestamp):
    date = datetime.fromtimestamp(timestamp)
    return f"{date.day} {date:%b %Y}"


@app.template_filter("shorten_middle")
def shorten_middle(text, length):
    """Trim the middle of long text, keeping the end ("… Vol 2") readable."""
    if len(text) <= length:
        return text
    tail = (length - 1) * 2 // 5
    head = length - 1 - tail
    return f"{text[:head].rstrip()}…{text[-tail:].lstrip()}"


class Book(NamedTuple):
    name: str
    added: float  # when it was first seen in the library
    size: int


def sorted_books(books, sort_order, opened):
    """Order books; opened maps the names the user has opened to history."""
    # Compare titles without the extension, so "Book" sorts before "Book 2".
    books = sorted(
        books,
        key=lambda book: (natural_key(display_title(book.name)), book.name),
        reverse=sort_order == "name_desc",
    )
    # The sorts below are stable, so ties stay in name order.
    if sort_order in ("newest", "oldest"):
        books.sort(key=lambda book: book.added, reverse=sort_order == "newest")
    elif sort_order in ("size_desc", "size_asc"):
        books.sort(key=lambda book: book.size, reverse=sort_order == "size_desc")
    elif sort_order == "recent":
        # Books never opened follow, newest first.
        books.sort(
            key=lambda book: (
                opened[book.name].opened_at if book.name in opened else 0,
                book.added,
            ),
            reverse=True,
        )
    return books


def safe_redirect(target):
    """True if target is a path on this site, such as "/library?page=2"."""
    # Browsers read "//host", "/\host" and "/<tab>/host" as links to another site.
    if not target.startswith("/") or target.startswith("//"):
        return False
    if "\\" in target or any(ord(c) < 32 for c in target):
        return False
    ref = urlparse(request.host_url)
    test = urlparse(urljoin(request.host_url, target))
    return test.scheme in ("http", "https") and ref.netloc == test.netloc


class PasswordProtected(Exception):
    """The PDF can't be opened without its password."""


class ConverterBusy(Exception):
    """Another EPUB is still being converted."""


_thumbnail_lock = threading.Lock()  # one at a time, to limit memory use


def generate_thumbnail(pdf_path, thumbnail_path):
    """Render in a separate process, so a bad PDF can't freeze or crash the app.
    Raises PasswordProtected, or subprocess.SubprocessError if it fails or takes
    too long."""
    script = os.path.join(app.root_path, "pdf_thumbnail.py")
    with _thumbnail_lock:
        result = subprocess.run(
            [sys.executable, script, os.path.abspath(pdf_path),
             os.path.abspath(thumbnail_path), str(THUMBNAIL_TIMEOUT)],
            timeout=THUMBNAIL_TIMEOUT, stdin=subprocess.DEVNULL,
        )
    if result.returncode == 3:  # NEEDS_PASSWORD in pdf_thumbnail.py
        raise PasswordProtected
    result.check_returncode()


_epub_lock = threading.Lock()  # one conversion at a time, they are heavy


def convert_epub(epub_path, pdf_path):
    """Convert in a separate process, so the app keeps responding meanwhile.
    Raises ConverterBusy if another conversion doesn't finish soon, or
    subprocess.SubprocessError if this one fails or takes too long."""
    script = os.path.join(app.root_path, "epub_to_pdf.py")
    if not _epub_lock.acquire(timeout=EPUB_QUEUE_TIMEOUT):
        raise ConverterBusy
    try:
        subprocess.run(
            [sys.executable, script, os.path.abspath(epub_path), os.path.abspath(pdf_path),
             str(EPUB_TIMEOUT)],
            check=True, timeout=EPUB_TIMEOUT, stdin=subprocess.DEVNULL,
        )
    finally:
        _epub_lock.release()


def remove_stale_staging():
    """Delete upload folders left behind when the app was killed mid-upload."""
    try:
        with os.scandir(app.config["UPLOAD_FOLDER"]) as it:
            for entry in it:
                if (
                    entry.name.startswith(STAGING_PREFIX)
                    and entry.is_dir(follow_symlinks=False)
                    and time.time() - entry.stat().st_mtime > STAGING_MAX_AGE
                ):
                    shutil.rmtree(entry.path, ignore_errors=True)
    except OSError:
        app.logger.exception("Could not clean up old upload folders")


# ── Directory cache ──────────────────────────────────────────────────────────
_CACHE_TTL = 15.0
_cache_lock = threading.Lock()
_cache: dict = {"stamp": 0.0, "pdfs": [], "thumbs": set()}


def _with_added_dates(books: list[Book]) -> list[Book]:
    """Replace file modification times with the dates the books were first seen,
    recording any new books. Falls back to the given times if the database fails."""
    try:
        with db.engine.begin() as conn:
            added = dict(conn.execute(db.select(BookAdded.filename, BookAdded.added_at)).all())
            now = time.time()
            new = [
                {"filename": book.name, "added_at": now}
                for book in books if book.name not in added
            ]
            if new:
                # Another worker may be recording the same books.
                conn.execute(insert(BookAdded).on_conflict_do_nothing(), new)
        added.update((row["filename"], row["added_at"]) for row in new)
    except (SQLAlchemyError, UnicodeEncodeError):
        app.logger.exception("Could not read or record when books were added")
        return books
    return [book._replace(added=added[book.name]) for book in books]


def set_added_now(filename):
    values = {"added_at": time.time()}
    try:
        with db.engine.begin() as conn:
            conn.execute(
                insert(BookAdded)
                .values(filename=filename, **values)
                .on_conflict_do_update(index_elements=["filename"], set_=values)
            )
    except SQLAlchemyError:
        app.logger.exception("Could not record when a book was added")


_unreadable_names: set[str] = set()  # already warned about


def _has_readable_name(name: str) -> bool:
    """False for names that aren't valid UTF-8, which can't be put in a link."""
    try:
        name.encode()
        return True
    except UnicodeEncodeError:
        if name not in _unreadable_names:
            _unreadable_names.add(name)
            app.logger.warning("Skipping a file whose name is not valid UTF-8: %a", name)
        return False


def _scan_library(folder: str) -> tuple[list[Book], set[str]]:
    """Return ([Book, ...], {thumb_names}) from a single scandir pass."""
    now = time.monotonic()
    with _cache_lock:
        if now - _cache["stamp"] < _CACHE_TTL:
            return _cache["pdfs"], _cache["thumbs"]
        pdfs: list[Book] = []
        thumbs: set[str] = set()
        with os.scandir(folder) as it:
            for entry in it:
                # Hidden files include the "._*" companions macOS creates.
                if entry.name.startswith(".") or not entry.is_file():
                    continue
                if not _has_readable_name(entry.name):
                    continue
                if is_pdf(entry.name):
                    stat = entry.stat()
                    pdfs.append(Book(entry.name, stat.st_mtime, stat.st_size))
                elif entry.name.endswith((".jpg", ".png")):
                    thumbs.add(entry.name)
        pdfs = _with_added_dates(pdfs)
        _cache.update(stamp=now, pdfs=pdfs, thumbs=thumbs)
        return pdfs, thumbs


def _invalidate_cache() -> None:
    with _cache_lock:
        _cache["stamp"] = 0.0


# ── Bulk thumbnail job ───────────────────────────────────────────────────────
# Runs in a background thread so the request returns immediately; the admin
# page polls /admin/thumbnails/status for progress. State lives on disk so
# every gunicorn worker sees the same job: progress in a JSON file, and "is a
# job running" as an flock on a lock file.

_THUMB_STATE_PATH = os.path.join(app.instance_path, "thumbnails.json")
_THUMB_LOCK_PATH = os.path.join(app.instance_path, "thumbnails.lock")
_THUMB_IDLE = {
    "mode": None, "total": 0, "done": 0, "generated": 0, "failed": [], "current": None,
}


@contextmanager
def _thumbnail_lock_check():
    """Hold this while testing the job lock. Testing takes the lock for a moment,
    which another request would otherwise mistake for a running job."""
    os.makedirs(app.instance_path, exist_ok=True)
    with open(_THUMB_LOCK_PATH + ".check", "a") as f:
        fcntl.flock(f, fcntl.LOCK_EX)
        yield


def _try_lock_thumbnail_job():
    """Return an open, exclusively-locked file object, or None if a job holds it.
    Call inside _thumbnail_lock_check()."""
    f = open(_THUMB_LOCK_PATH, "a")
    try:
        fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        f.close()
        return None
    return f


def _write_thumbnail_state(state: dict) -> None:
    tmp = _THUMB_STATE_PATH + ".tmp"
    with open(tmp, "w") as f:
        json.dump(state, f)
    os.replace(tmp, _THUMB_STATE_PATH)


def _read_thumbnail_state() -> dict:
    # Checked before reading the file, so a finished job is never shown with
    # progress from before it finished.
    with _thumbnail_lock_check():
        lock = _try_lock_thumbnail_job()
        if lock:
            lock.close()
    try:
        with open(_THUMB_STATE_PATH) as f:
            state = json.load(f)
    except (OSError, ValueError):
        state = dict(_THUMB_IDLE)
    state["running"] = lock is None
    return state


def _run_thumbnail_job(lock, folder: str, pdfs: list[str], mode: str) -> None:
    state = {**_THUMB_IDLE, "mode": mode, "total": len(pdfs), "failed": []}
    try:
        for name in pdfs:
            state["current"] = name
            _write_thumbnail_state(state)
            pdf_path = os.path.join(folder, name)
            try:
                generate_thumbnail(pdf_path, pdf_path + ".jpg")
                # The .jpg takes precedence, so any legacy .png is now stale.
                if mode == "all" and os.path.exists(pdf_path + ".png"):
                    os.remove(pdf_path + ".png")
                state["generated"] += 1
            except Exception:
                state["failed"].append(name)
            state["done"] += 1
            _invalidate_cache()
        state["current"] = None
        _write_thumbnail_state(state)
    finally:
        lock.close()  # releases the flock


_admin_failures: dict[tuple[str, str], list[float]] = {}
_admin_failures_lock = threading.Lock()


def _admin_device_serializer():
    # Salted with the credentials, so changing them voids existing cookies.
    return URLSafeTimedSerializer(
        app.config["SECRET_KEY"], salt=f"admin-device:{EnvAdminUser().get_id()}"
    )


def _admin_device():
    """ID of this browser if the built-in admin has signed in on it, else None."""
    try:
        return _admin_device_serializer().loads(
            request.cookies.get(ADMIN_DEVICE_COOKIE, ""), max_age=ADMIN_DEVICE_MAX_AGE
        )
    except BadSignature:
        return None


def _remember_admin_device(response):
    response.set_cookie(
        ADMIN_DEVICE_COOKIE,
        _admin_device_serializer().dumps(_admin_device() or secrets.token_hex(16)),
        max_age=ADMIN_DEVICE_MAX_AGE,
        httponly=True,
        samesite="Lax",
        secure=app.config["SESSION_COOKIE_SECURE"],
    )
    return response


def _check_admin_password(password):
    """True if correct, False if wrong, None if there were too many failures."""
    # ProxyFix replaces remote_addr with the forwarded address, keeping the original.
    original = request.environ.get("werkzeug.proxy_fix.orig", {})
    device = _admin_device()
    if device:
        limits = {("device", device): ADMIN_LOGIN_CLIENT_LIMIT}
    else:
        limits = {
            ("client", request.remote_addr or ""): ADMIN_LOGIN_CLIENT_LIMIT,
            ("peer", original.get("REMOTE_ADDR") or ""): ADMIN_LOGIN_PEER_LIMIT,
        }
    now = time.monotonic()
    with _admin_failures_lock:
        for key, times in list(_admin_failures.items()):
            times[:] = [t for t in times if now - t < ADMIN_LOGIN_WINDOW]
            if not times:
                del _admin_failures[key]
        if any(len(_admin_failures.get(key, ())) >= limit for key, limit in limits.items()):
            return None
        if secrets.compare_digest(password.encode(), APP_PASSWORD.encode()):
            for key in limits:
                if key[0] != "peer":  # shared with other people
                    _admin_failures.pop(key, None)
            return True
        for key in limits:
            _admin_failures.setdefault(key, []).append(now)
        return False


def _register_failed_login(user):
    """Count a failed attempt and lock the account once the limit is reached."""
    # Added up by the database, so simultaneous attempts all count.
    user.failed_logins = func.coalesce(User.failed_logins, 0) + 1
    db.session.flush()
    limit = get_max_failed_logins()
    if limit > 0 and user.failed_logins >= limit:
        user.locked = True
    db.session.commit()


@app.route("/", methods=["GET", "POST"])
def login():
    if current_user.is_authenticated:
        return redirect(url_for("index"))
    form = LoginForm()
    if form.validate_on_submit():
        username = form.username.data
        password = form.password.data
        next_page = request.args.get("next")
        target = next_page if next_page and safe_redirect(next_page) else url_for("index")
        # The env-var admin is a recovery account: throttled, but never locked.
        if username == APP_USER:
            correct = _check_admin_password(password)
            if correct:
                login_user(EnvAdminUser())
                return _remember_admin_device(redirect(target))
            if correct is None:
                flash("Too many failed attempts. Try again in a few minutes.", "danger")
            else:
                flash("Invalid username or password.", "danger")
        else:
            db_user = User.query.filter_by(username=username).first()
            if db_user and db_user.locked:
                flash("This account is locked. Ask an admin to unlock it.", "danger")
            elif db_user and db_user.check_password(password):
                if db_user.failed_logins:
                    db_user.failed_logins = 0
                    db.session.commit()
                login_user(db_user)
                return redirect(target)
            else:
                if db_user:
                    _register_failed_login(db_user)
                flash("Invalid username or password.", "danger")
    return render_template(
        "login.html", form=form, oidc_enabled=OIDC_ENABLED, oidc_provider_name=OIDC_PROVIDER_NAME
    )


@app.route("/logout")
@login_required
def logout():
    logout_user()
    return redirect(url_for("login"))


def _claim_str(claims, key):
    value = claims.get(key)
    return value.strip() if isinstance(value, str) and value.strip() else None


def _free_username(*candidates):
    """First candidate that is usable as a new, unique username."""
    for candidate in candidates:
        if not candidate:
            continue
        candidate = candidate[:80]
        if candidate != APP_USER and not User.query.filter_by(username=candidate).first():
            return candidate
    base = (next((c for c in candidates if c), None) or "user")[:70]
    while True:
        candidate = f"{base}-{secrets.token_hex(4)}"
        if not User.query.filter_by(username=candidate).first():
            return candidate


def _resolve_oidc_user(claims):
    """Map OIDC claims to a local User. Returns (user, error_message)."""
    sub = claims["sub"]
    username = _claim_str(claims, OIDC_USERNAME_CLAIM)
    email = _claim_str(claims, OIDC_EMAIL_CLAIM)
    email = email.lower() if email else None
    name = _claim_str(claims, OIDC_NAME_CLAIM)
    email_verified = claims.get("email_verified") in (True, "true")

    # 1. Already linked to this identity.
    user = User.query.filter_by(oidc_sub=sub).first()

    # 2. Merge into an existing, not-yet-linked local account. The account keeps
    #    its role. Email matches require the provider to have verified the email.
    if user is None and email and email_verified:
        matches = User.query.filter(
            func.lower(User.email) == email, User.oidc_sub.is_(None)
        ).all()
        if len(matches) == 1:
            user = matches[0]

    # 3. Otherwise create a reader; an admin can promote them later. Do not
    #    adopt an existing local account by username: many providers let users
    #    set their own preferred_username.
    if user is None:
        if not OIDC_AUTO_CREATE_USERS:
            return None, "There is no account for this user. Ask an admin to create one."
        desired = (username or email or "")[:80]
        if desired and User.query.filter_by(username=desired).first():
            return None, (
                f"A user named “{desired}” already exists. "
                "Ask an admin to link your account."
            )
        user = User(
            username=_free_username(username, email, f"oidc-{sub}"),
            role="reader",
            # SSO-only account: an unguessable password nobody knows.
            password_hash=generate_password_hash(secrets.token_urlsafe(32)),
        )
        db.session.add(user)

    user.oidc_sub = sub
    if email:
        user.email = email
    if name:
        user.name = name
    try:
        db.session.commit()
    except IntegrityError:
        # Another login for the same identity won a race; let the user retry.
        db.session.rollback()
        return None, "Sign-in failed, please try again."
    return user, None


@app.route("/login/oidc")
def oidc_login():
    if not OIDC_ENABLED:
        return redirect(url_for("login"))
    next_page = request.args.get("next")
    session["oidc_next"] = next_page if next_page and safe_redirect(next_page) else None
    redirect_uri = OIDC_REDIRECT_URI or url_for("oidc_callback", _external=True)
    return oauth.oidc.authorize_redirect(redirect_uri)


@app.route("/login/oidc/callback")
def oidc_callback():
    if not OIDC_ENABLED:
        return redirect(url_for("login"))
    try:
        token = oauth.oidc.authorize_access_token()
        claims = dict(token.get("userinfo") or {})
        # Some providers (e.g. Authelia) only return profile claims from the
        # userinfo endpoint rather than in the ID token.
        if oauth.oidc.load_server_metadata().get("userinfo_endpoint"):
            extra = oauth.oidc.userinfo(token=token)
            if extra.get("sub") == claims.get("sub"):
                claims.update(extra)
    except Exception:
        app.logger.exception("OIDC sign-in failed")
        flash(f"{OIDC_PROVIDER_NAME} sign-in failed.", "danger")
        return redirect(url_for("login"))
    if not claims.get("sub"):
        flash(f"{OIDC_PROVIDER_NAME} sign-in failed.", "danger")
        return redirect(url_for("login"))

    user, error = _resolve_oidc_user(claims)
    if error:
        flash(error, "danger")
        return redirect(url_for("login"))
    login_user(user)
    return redirect(session.pop("oidc_next", None) or url_for("index"))


@app.errorhandler(413)
def payload_too_large(e):
    if request.endpoint == "upload_file":
        message = f"That file is too large. The maximum upload size is {MAX_UPLOAD_MB} MB."
    else:
        message = "That request is too large."
    return render_template("error.html", error_message=message), 413


@app.errorhandler(500)
def internal_server_error(e):
    return (
        jsonify(
            {
                "error": "Sorry, the app encountered a 500 internal server error. It just doesn't like you today."
            }
        ),
        500,
    )


def thumbnail_name(filename, thumb_set):
    for candidate in (f"{filename}.jpg", f"{filename}.png"):
        if candidate in thumb_set:
            return candidate
    return "pdf-file.png"


def book_card(book, thumb_set, history=None):
    return {
        "file": book.name,
        "thumbnail": thumbnail_name(book.name, thumb_set),
        "added": book.added,
        "size": book.size,
        "page": history.page if history else None,
        "pages": history.pages if history else None,
    }


def recent_cards(books, thumb_set, opened):
    """The "Recently opened" row."""
    recent = sorted(
        (book for book in books if book.name in opened),
        key=lambda book: opened[book.name].opened_at,
        reverse=True,
    )[:RECENT_COUNT]
    return [book_card(book, thumb_set, opened[book.name]) for book in recent]


def render_library(query=None):
    """One page of the library, or of the books matching query."""
    per_page = requested_per_page()
    sort_order = requested_sort()
    only_favourites = request.args.get("favourites") == "1"
    all_books, thumb_set = _scan_library(app.config["UPLOAD_FOLDER"])
    # ?find=<filename> opens the page that book is on and highlights it.
    found = request.args.get("find")
    if found and in_library(found) and not any(book.name == found for book in all_books):
        # Another worker stored it after this one last scanned the folder.
        _invalidate_cache()
        all_books, thumb_set = _scan_library(app.config["UPLOAD_FOLDER"])
    opened = reading_history()
    favourites = favourite_names()

    books = all_books
    if only_favourites:
        books = [book for book in books if book.name in favourites]
    if query:
        books = matching_books(books, query)
    books = sorted_books(books, sort_order, opened)

    last_page = max(1, math.ceil(len(books) / per_page))
    page = clamped_page(last_page)
    position = next((i for i, book in enumerate(books) if book.name == found), None)
    if position is not None:
        page = position // per_page + 1
    start = (page - 1) * per_page

    # Jump bar: where each letter starts, as {letter: (page, first filename)}.
    letters = {}
    if sort_order in ("name_asc", "name_desc") and last_page > 1:
        for i, book in enumerate(books):
            letters.setdefault(index_letter(book.name), (i // per_page + 1, book.name))

    # None leaves the row out; an empty one can still fill up without a reload.
    recent = None
    if not query and not only_favourites and page == 1 and sort_order != "recent":
        recent = recent_cards(all_books, thumb_set, opened)

    return render_template(
        "index.html",
        files=[book_card(book, thumb_set) for book in books[start:start + per_page]],
        recent=recent,
        has_history=bool(opened),
        favourites=favourites,
        only_favourites=only_favourites,
        letters=letters,
        letter_starts={name: letter for letter, (_, name) in letters.items()},
        found=found,
        query=query,
        pagination=Pagination(page=page, per_page=per_page, total=len(books)),
        last=last_page,
        sort_order=sort_order,
        sort_options=SORT_OPTIONS,
        per_page=per_page,
    )


@app.route("/library")
@login_required
def index():
    return render_library()


@app.route("/search")
@login_required
def search():
    return render_library(request.args.get("query", "").strip())


@app.route("/preferences/sort", methods=["POST"])
@login_required
def save_sort():
    """Remember the sort order for this account, on all its devices."""
    choice = request.form.get("sort")
    if choice not in {value for value, _ in SORT_OPTIONS}:
        return jsonify({"error": "Invalid sort order"}), 400
    db.session.execute(
        insert(UserPreference)
        .values(user_id=current_user.id, sort=choice)
        .on_conflict_do_update(index_elements=["user_id"], set_={"sort": choice})
    )
    db.session.commit()
    return "", 204


@app.route("/recent")
@login_required
def recent_row():
    """The "Recently opened" row on its own, to refresh it in an open page."""
    books, thumb_set = _scan_library(app.config["UPLOAD_FOLDER"])
    return render_template("_recent.html", recent=recent_cards(books, thumb_set, reading_history()))


@app.route("/history/remove", methods=["POST"])
@login_required
def remove_history():
    """Forget one book the current user opened, or all of them (all=1)."""
    history = ReadingHistory.query.filter_by(user_id=current_user.id)
    if request.form.get("all") != "1":
        history = history.filter_by(filename=request.form.get("filename", ""))
    history.delete()
    db.session.commit()
    return recent_row()


@app.route("/favourites", methods=["POST"])
@login_required
def set_favourite():
    filename = request.form.get("filename", "")
    if not in_library(filename):
        return jsonify({"error": "Book not found"}), 404
    if request.form.get("on") == "1":
        db.session.execute(
            insert(Favourite)
            .values(user_id=current_user.id, filename=filename)
            .on_conflict_do_nothing()
        )
    else:
        Favourite.query.filter_by(user_id=current_user.id, filename=filename).delete()
    db.session.commit()
    return "", 204


@app.route("/read/<filename>")
@login_required
def read_book(filename):
    """The built-in reader, opened at the page the user was last on."""
    if not in_library(filename):
        abort(404)
    record_opened(filename)
    history = db.session.get(ReadingHistory, (current_user.id, filename))
    response = app.make_response(render_template(
        "reader.html", filename=filename, start_page=(history and history.page) or 1
    ))
    # A cached copy would reopen the book at an old page, on Back or Forward.
    response.headers["Cache-Control"] = "no-store"
    return response


@app.route("/progress", methods=["POST"])
@login_required
def save_progress():
    filename = request.form.get("filename", "")
    page = request.form.get("page", type=int)
    pages = request.form.get("pages", type=int)
    if not in_library(filename):
        return jsonify({"error": "Book not found"}), 404
    if not (page and pages and 1 <= page <= pages <= 1_000_000):
        return jsonify({"error": "Invalid page"}), 400
    if request.form.get("initial") == "1":
        # Sent on opening, before the reader has moved: never replaces a saved page.
        history = db.session.get(ReadingHistory, (current_user.id, filename))
        if history and history.page:
            return "", 204
    record_opened(filename, page, pages)
    return "", 204


@app.route("/upload", methods=["POST"])
@login_required
def upload_file():
    if current_user.role not in ["admin", "maintainer"]:
        flash("Unauthorized access!", "danger")
        return redirect(url_for("index"))

    file = request.files.get("file")
    if file is None or file.filename == "":
        flash("Choose a file to upload.", "danger")
        return redirect(url_for("index"))
    if not safe_name(file.filename):
        flash("Invalid file name.", "danger")
        return redirect(url_for("index"))
    if file and allowed_file(file.filename):
        folder = app.config["UPLOAD_FOLDER"]
        final_name = upload_target(file.filename)
        # The thumbnail's name is the longest one stored.
        if len(os.fsencode(final_name + ".jpg")) > MAX_NAME_BYTES:
            flash("That file name is too long. Rename the file and try again.", "danger")
            return redirect(url_for("index"))
        final_path = os.path.join(folder, final_name)
        replacing = os.path.exists(final_path)
        # The browser asks before replacing; this catches anything that
        # skipped the prompt, or a file that appeared since it was shown.
        if replacing and request.form.get("overwrite") != "1":
            flash(f"“{final_name}” already exists.", "warning")
            return redirect(url_for("index"))

        # Build the PDF and its thumbnail in a staging dir, so a bad upload
        # never touches the library — in particular, never destroys the file
        # it was meant to replace. The dir lives inside the library (same
        # filesystem, so moving out of it is atomic); library scans skip dirs.
        remove_stale_staging()
        staging = tempfile.mkdtemp(dir=folder, prefix=STAGING_PREFIX)
        try:
            staged_pdf = os.path.join(staging, final_name)
            if file.filename.rsplit(".", 1)[1].lower() == "epub":
                staged_epub = os.path.join(staging, "upload.epub")
                file.save(staged_epub)
                try:
                    convert_epub(staged_epub, staged_pdf)
                except ConverterBusy:
                    flash(
                        "Another EPUB is still being converted, so yours was not added. "
                        "Try again in a few minutes.", "warning",
                    )
                    return redirect(url_for("index"))
                except subprocess.TimeoutExpired:
                    return render_template(
                        "error.html",
                        error_message="Converting this EPUB to PDF took too long, so it was not added.",
                    )
                except (OSError, subprocess.SubprocessError):
                    app.logger.exception("Could not convert an EPUB")
                    return render_template(
                        "error.html",
                        error_message="Could not convert EPUB to PDF. The file may be malformed.",
                    )
            else:
                file.save(staged_pdf)

            staged_thumb = staged_pdf + ".jpg"
            protected = False
            try:
                generate_thumbnail(staged_pdf, staged_thumb)
            except PasswordProtected:
                protected = True  # fine to store, but has no thumbnail
            except Exception:
                if replacing:
                    error_message = (
                        f"Could not read the new “{final_name}”. The PDF may be malformed. "
                        "The existing file was kept."
                    )
                    return render_template("error.html", error_message=error_message)
                os.replace(staged_pdf, final_path)
                remove_thumbnails(final_name)
                set_added_now(final_name)
                _invalidate_cache()
                error_message = (
                    "Could not generate thumbnail. The PDF may be malformed. "
                    "You may still view it if your client supports it."
                )
                return render_template("error.html", error_message=error_message)

            os.replace(staged_pdf, final_path)
            # Drop any .png left by the file this replaced; the .jpg is overwritten.
            remove_thumbnails(final_name)
            if not protected:
                os.replace(staged_thumb, final_path + ".jpg")
            if replacing:
                forget_pages(final_name)
            set_added_now(final_name)
            _invalidate_cache()
            # The new file may be on another page, depending on the sort order.
            verb = "Replaced" if replacing else "Uploaded"
            message = Markup('{} “{}”. <a href="{}">Show</a>').format(
                verb,
                shorten_middle(display_title(final_name), 60),
                url_for("index", find=final_name),
            )
            flash(message, "toast")
            return redirect(url_for("index"))
        finally:
            shutil.rmtree(staging, ignore_errors=True)

    flash("Unsupported file type. Please upload a PDF or EPUB.", "danger")
    return redirect(url_for("index"))


@app.route("/upload/check")
@login_required
def upload_check():
    """Tell the upload form whether a file would replace one already in the library."""
    if current_user.role not in ["admin", "maintainer"]:
        return jsonify({"error": "Unauthorized"}), 403
    filename = request.args.get("name", "")
    if not (safe_name(filename) and allowed_file(filename)):
        return jsonify({"exists": False})
    final_name = upload_target(filename)
    exists = os.path.exists(os.path.join(app.config["UPLOAD_FOLDER"], final_name))
    return jsonify({"exists": exists, "name": final_name})


@app.route("/library/<filename>")
@login_required
def uploaded_file(filename):
    # Openings are recorded by read_book(): viewers keep requesting parts of a
    # book while it is open, which would bring back history the user cleared.
    if not (in_library(filename) or is_thumbnail(filename)):
        abort(404)
    return send_from_directory(app.config["UPLOAD_FOLDER"], filename)


@app.route("/delete", methods=["POST"])
@login_required
def delete_file():
    if current_user.role not in ["admin", "maintainer"]:
        flash("Unauthorized access!", "danger")
        return redirect(url_for("index"))

    filename = request.form["filename"]
    file_path = os.path.join(app.config["UPLOAD_FOLDER"], filename)
    if in_library(filename):
        os.remove(file_path)
        remove_thumbnails(filename)
        _invalidate_cache()
        # The book is gone either way, so a database error here isn't the user's
        # problem: leftover rows are ignored.
        try:
            for table in (ReadingHistory, Favourite, BookAdded):
                table.query.filter_by(filename=filename).delete()
            db.session.commit()
        except SQLAlchemyError:
            db.session.rollback()
            app.logger.exception("Could not remove records of a deleted book")
        flash("File deleted.", "toast")
    else:
        flash("File not found.", "error")
    return redirect(url_for("index"))


@app.route("/admin", methods=["GET", "POST"])
@login_required
def admin():
    if current_user.role != "admin":
        flash("Unauthorized access!", "danger")
        return redirect(url_for("index"))

    form = UserForm()
    if form.validate_on_submit():
        username = form.username.data
        password = form.password.data
        role = form.role.data
        email = (form.email.data or "").strip().lower() or None
        # The login form always takes APP_USER to mean the built-in admin.
        if username == APP_USER or User.query.filter_by(username=username).first():
            flash("Username already exists.", "danger")
        elif email and User.query.filter(func.lower(User.email) == email).first():
            flash("Email already in use.", "danger")
        else:
            new_user = User(username=username, role=role, email=email)
            new_user.set_password(password)
            db.session.add(new_user)
            db.session.commit()
            flash("User added successfully.", "success")
            return redirect(url_for("admin"))

    users = User.query.all()
    return render_template(
        "admin.html",
        form=form,
        users=users,
        roles=ROLES,
        max_failed_logins=get_max_failed_logins(),
    )


@app.route("/admin/settings", methods=["POST"])
@login_required
def update_settings():
    if current_user.role != "admin":
        flash("Unauthorized access!", "danger")
        return redirect(url_for("index"))

    value = request.form.get("max_failed_logins", type=int)
    if value is None or value < 0:
        flash("Enter 0 or a positive number of attempts.", "danger")
    else:
        set_max_failed_logins(value)
        if value == 0:
            flash("Account lockout disabled.", "success")
        else:
            flash(f"Accounts now lock after {value} failed attempts.", "success")
    return redirect(url_for("admin"))


@app.route("/unlock_user", methods=["POST"])
@login_required
def unlock_user():
    if current_user.role != "admin":
        flash("Unauthorized access!", "danger")
        return redirect(url_for("index"))

    user = db.session.get(User, request.form.get("user_id", type=int))
    if not user:
        flash("User not found.", "error")
    else:
        user.locked = False
        user.failed_logins = 0
        db.session.commit()
        flash(f"{user.username} unlocked.", "success")
    return redirect(url_for("admin"))


@app.route("/delete_user", methods=["POST"])
@login_required
def delete_user():
    if current_user.role != "admin":
        flash("Unauthorized access!", "danger")
        return redirect(url_for("index"))

    user_id = request.form["user_id"]
    user = db.session.get(User, user_id)
    if user:
        # SQLite can reuse the ID, so don't leave these for the next account.
        ReadingHistory.query.filter_by(user_id=user.id).delete()
        UserPreference.query.filter_by(user_id=user.id).delete()
        Favourite.query.filter_by(user_id=user.id).delete()
        db.session.delete(user)
        db.session.commit()
        flash("User deleted successfully.", "success")
    else:
        flash("User not found.", "error")
    return redirect(url_for("admin"))


@app.route("/update_user_role", methods=["POST"])
@login_required
def update_user_role():
    if current_user.role != "admin":
        flash("Unauthorized access!", "danger")
        return redirect(url_for("index"))

    user = db.session.get(User, request.form.get("user_id", type=int))
    role = request.form.get("role")
    if not user:
        flash("User not found.", "error")
    elif role not in dict(ROLES):
        flash("Invalid role.", "danger")
    else:
        user.role = role
        db.session.commit()
        flash(f"{user.username} is now a {role}.", "success")
    return redirect(url_for("admin"))


@app.route("/update_user_email", methods=["POST"])
@login_required
def update_user_email():
    """Set or clear a user's email, which is what links SSO sign-ins to them."""
    if current_user.role != "admin":
        flash("Unauthorized access!", "danger")
        return redirect(url_for("index"))

    user = db.session.get(User, request.form.get("user_id", type=int))
    email = request.form.get("email", "").strip().lower() or None
    if not user:
        flash("User not found.", "error")
    elif user.oidc_sub:
        flash(f"{user.username}'s email comes from {OIDC_PROVIDER_NAME}.", "danger")
    elif email and (len(email) > 255 or not re.fullmatch(r"[^@\s]+@[^@\s]+", email)):
        flash("Enter a valid email address.", "danger")
    elif email and User.query.filter(func.lower(User.email) == email, User.id != user.id).first():
        flash("Email already in use.", "danger")
    else:
        user.email = email
        db.session.commit()
        flash(f"Email {'updated' if email else 'removed'} for {user.username}.", "success")
    return redirect(url_for("admin"))


@app.route("/admin/thumbnails", methods=["POST"])
@login_required
def start_thumbnail_job():
    if current_user.role != "admin":
        return jsonify({"error": "Unauthorized"}), 403

    mode = request.form.get("mode")
    if mode not in ("missing", "all"):
        return jsonify({"error": "Invalid mode"}), 400

    with _thumbnail_lock_check():
        lock = _try_lock_thumbnail_job()
    if lock is None:
        return jsonify({"error": "A thumbnail job is already running"}), 409

    folder = app.config["UPLOAD_FOLDER"]
    with os.scandir(folder) as it:
        names = {e.name for e in it if e.is_file() and not e.name.startswith(".")}
    pdfs = sorted(n for n in names if is_pdf(n))
    if mode == "missing":
        pdfs = [n for n in pdfs if f"{n}.jpg" not in names and f"{n}.png" not in names]

    # Write the fresh state before responding so no poll sees the previous job.
    _write_thumbnail_state({**_THUMB_IDLE, "mode": mode, "total": len(pdfs)})
    if pdfs:
        threading.Thread(
            target=_run_thumbnail_job, args=(lock, folder, pdfs, mode), daemon=True
        ).start()
    else:
        lock.close()
    return thumbnail_job_status()


@app.route("/admin/thumbnails/status")
@login_required
def thumbnail_job_status():
    if current_user.role != "admin":
        return jsonify({"error": "Unauthorized"}), 403
    return jsonify(_read_thumbnail_state())


@app.route("/favicon.ico")
def favicon():
    return send_from_directory(
        os.path.join(app.root_path, "static"),
        "favicon.ico",
        mimetype="image/vnd.microsoft.icon",
    )


def _check_default_credentials():
    """Warn (or, in strict mode, refuse to start) on the default admin password."""
    if APP_PASSWORD != "password":
        return
    if STRICT_MODE:
        raise RuntimeError(
            "Refusing to start with the default admin password while "
            "DOCKER_PDF_SERVER_STRICT is enabled. Set DOCKER_PDF_SERVER_PASSWORD."
        )
    bar = "!" * 72
    app.logger.warning(
        "\n%s\n"
        "SECURITY WARNING: the admin account is using the default password.\n"
        "Anyone who can reach this instance can sign in as an administrator.\n"
        "Set DOCKER_PDF_SERVER_PASSWORD (and DOCKER_PDF_SERVER_USER) to secure it.\n"
        "%s",
        bar, bar,
    )


def init_db():
    # Every gunicorn worker imports this module at the same time; serialise
    # create_all() so they don't all race to create the tables on a fresh DB.
    os.makedirs(app.instance_path, exist_ok=True)
    with open(os.path.join(app.instance_path, "db-init.lock"), "a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        with app.app_context():
            db.create_all()
            _migrate_user_table()
            _migrate_history_table()
            _seed_added_dates()


def _migrate_user_table():
    # create_all() never alters existing tables, so add columns introduced
    # after a database was first created.
    existing = {c["name"] for c in inspect(db.engine).get_columns("user")}
    with db.engine.begin() as conn:
        for column in ("email", "name"):
            if column not in existing:
                conn.execute(text(f'ALTER TABLE "user" ADD COLUMN {column} VARCHAR(255)'))
        if "oidc_sub" not in existing:
            # SQLite can't add a UNIQUE column, so enforce it with an index.
            conn.execute(text('ALTER TABLE "user" ADD COLUMN oidc_sub VARCHAR(255)'))
            conn.execute(text('CREATE UNIQUE INDEX ix_user_oidc_sub ON "user" (oidc_sub)'))
        if "failed_logins" not in existing:
            conn.execute(text('ALTER TABLE "user" ADD COLUMN failed_logins INTEGER NOT NULL DEFAULT 0'))
        if "locked" not in existing:
            conn.execute(text('ALTER TABLE "user" ADD COLUMN locked BOOLEAN NOT NULL DEFAULT 0'))
        if "session_token" not in existing:
            conn.execute(text('ALTER TABLE "user" ADD COLUMN session_token VARCHAR(64)'))
        conn.execute(text(
            'UPDATE "user" SET session_token = lower(hex(randomblob(16))) WHERE session_token IS NULL'
        ))


def _migrate_history_table():
    existing = {c["name"] for c in inspect(db.engine).get_columns("reading_history")}
    with db.engine.begin() as conn:
        for column in ("page", "pages"):
            if column not in existing:
                conn.execute(text(f"ALTER TABLE reading_history ADD COLUMN {column} INTEGER"))


def _seed_added_dates():
    """Once per database: date the books already in the library by their file
    modification time, so they don't all look like they were added today."""
    if db.session.get(Setting, "added_dates_seeded"):
        return
    try:
        with os.scandir(app.config["UPLOAD_FOLDER"]) as it:
            for entry in it:
                if in_library(entry.name) and entry.name.isprintable():
                    db.session.merge(
                        BookAdded(filename=entry.name, added_at=entry.stat().st_mtime)
                    )
    except FileNotFoundError:
        pass  # no library folder yet
    db.session.add(Setting(key="added_dates_seeded", value="1"))
    db.session.commit()


_check_default_credentials()
init_db()
remove_stale_staging()

if __name__ == "__main__":
    app.run(port=3030, debug=False)
