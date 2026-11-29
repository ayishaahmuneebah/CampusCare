"""Smart Campus - Student Complaint Management Portal (Flask + SQLite)."""
import csv
import io
import os
import re
import secrets
import sqlite3
from datetime import datetime
from functools import wraps

from flask import (Flask, Response, abort, flash, g, redirect, render_template,
                   request, send_from_directory, session, url_for)
from werkzeug.security import check_password_hash, generate_password_hash

# --------------------------------------------------------------------------
# Configuration
# --------------------------------------------------------------------------
BASE_DIR = os.path.abspath(os.path.dirname(__file__))
DATABASE = os.path.join(BASE_DIR, "database.db")
UPLOAD_FOLDER = os.path.join(BASE_DIR, "static", "uploads")
os.makedirs(UPLOAD_FOLDER, exist_ok=True)

STATUSES = ["Pending", "In Progress", "Resolved", "Rejected"]
PRIORITIES = ["Low", "Medium", "High", "Urgent"]
DEPARTMENTS = ["Maintenance", "IT Services", "Electrical", "Plumbing",
               "Housekeeping", "Library", "Administration"]
STUDENT_BRANCHES = ["Computer Science and Engineering", "Information Science",
                    "Electronics and Communication", "Electrical and Electronics",
                    "Mechanical Engineering", "Civil Engineering",
                    "Artificial Intelligence and ML", "MBA", "Other"]
LOCATIONS = ["Main Building", "Block A", "Block B", "Block C", "Computer Lab",
             "Laboratory", "Library", "Canteen", "Hostel", "Auditorium",
             "Playground", "Parking Area", "Washroom", "Campus Grounds", "Other"]
DEFAULT_CATEGORIES = [
    ("Classroom issues", "Maintenance"),
    ("Laboratory equipment problems", "Maintenance"),
    ("Wi-Fi and internet issues", "IT Services"),
    ("Washroom maintenance", "Plumbing"),
    ("Drinking water problems", "Plumbing"),
    ("Electricity and lighting", "Electrical"),
    ("Library issues", "Library"),
    ("Cleanliness and sanitation", "Housekeeping"),
    ("Other issues", "Administration"),
]
MAX_UPLOAD_MB = 5
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
ROLL_RE = re.compile(r"^[A-Za-z0-9\-/]{3,20}$")
NAME_RE = re.compile(r"^[A-Za-z][A-Za-z .'\-]{1,59}$")


def load_secret_key():
    env_key = os.environ.get("SECRET_KEY")
    if env_key:
        return env_key
    path = os.path.join(BASE_DIR, "secret.key")
    if os.path.exists(path):
        with open(path) as fh:
            return fh.read().strip()
    key = secrets.token_hex(32)
    with open(path, "w") as fh:
        fh.write(key)
    return key


app = Flask(__name__)
app.config.update(
    SECRET_KEY=load_secret_key(),
    MAX_CONTENT_LENGTH=MAX_UPLOAD_MB * 1024 * 1024,
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    PERMANENT_SESSION_LIFETIME=60 * 60 * 4,
)

# --------------------------------------------------------------------------
# Database
# --------------------------------------------------------------------------
SCHEMA = """
CREATE TABLE IF NOT EXISTS students (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    roll_no TEXT NOT NULL UNIQUE,
    email TEXT NOT NULL UNIQUE,
    department TEXT NOT NULL,
    password_hash TEXT NOT NULL,
    is_active INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS staff (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    email TEXT NOT NULL UNIQUE,
    department TEXT NOT NULL,
    password_hash TEXT NOT NULL,
    is_active INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS admin (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL UNIQUE,
    name TEXT NOT NULL,
    password_hash TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS categories (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL UNIQUE,
    default_department TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS complaints (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    complaint_id TEXT NOT NULL UNIQUE,
    student_id INTEGER NOT NULL,
    category_id INTEGER NOT NULL,
    title TEXT NOT NULL,
    description TEXT NOT NULL,
    location TEXT NOT NULL,
    image TEXT,
    priority TEXT NOT NULL DEFAULT 'Medium',
    status TEXT NOT NULL DEFAULT 'Pending',
    department TEXT NOT NULL,
    assigned_staff_id INTEGER,
    remarks TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    resolved_at TEXT,
    FOREIGN KEY (student_id) REFERENCES students(id) ON DELETE CASCADE,
    FOREIGN KEY (category_id) REFERENCES categories(id) ON DELETE RESTRICT,
    FOREIGN KEY (assigned_staff_id) REFERENCES staff(id) ON DELETE SET NULL
);
CREATE TABLE IF NOT EXISTS complaint_updates (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    complaint_id INTEGER NOT NULL,
    updated_by_role TEXT NOT NULL,
    updated_by_name TEXT NOT NULL,
    old_status TEXT,
    new_status TEXT NOT NULL,
    department TEXT,
    remarks TEXT,
    created_at TEXT NOT NULL,
    FOREIGN KEY (complaint_id) REFERENCES complaints(id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_complaints_student ON complaints(student_id);
CREATE INDEX IF NOT EXISTS idx_complaints_status ON complaints(status);
CREATE INDEX IF NOT EXISTS idx_updates_complaint ON complaint_updates(complaint_id);
"""


def now():
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DATABASE)
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys = ON")
    return g.db


@app.teardown_appcontext
def close_db(_exc):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def query(sql, args=(), one=False):
    cur = get_db().execute(sql, args)
    rows = cur.fetchall()
    cur.close()
    return (rows[0] if rows else None) if one else rows


def init_db():
    db = sqlite3.connect(DATABASE)
    db.execute("PRAGMA foreign_keys = ON")
    db.executescript(SCHEMA)
    if db.execute("SELECT COUNT(*) FROM admin").fetchone()[0] == 0:
        db.execute("INSERT INTO admin (username, name, password_hash) VALUES (?,?,?)",
                   ("admin", "System Administrator", generate_password_hash("Admin@123")))
    if db.execute("SELECT COUNT(*) FROM categories").fetchone()[0] == 0:
        db.executemany("INSERT INTO categories (name, default_department) VALUES (?,?)",
                       DEFAULT_CATEGORIES)
    if db.execute("SELECT COUNT(*) FROM staff").fetchone()[0] == 0:
        db.executemany(
            "INSERT INTO staff (name, email, department, password_hash, created_at) VALUES (?,?,?,?,?)",
            [("Ravi Kumar", "staff@campus.edu", "Maintenance", generate_password_hash("Staff@123"), now()),
             ("Anita Rao", "it@campus.edu", "IT Services", generate_password_hash("Staff@123"), now())])
    db.commit()
    db.close()


# --------------------------------------------------------------------------
# Security helpers: sessions, roles, CSRF, uploads
# --------------------------------------------------------------------------
LOGIN_ENDPOINT = {"student": "login", "staff": "staff_login", "admin": "admin_login"}
HOME_ENDPOINT = {"student": "student_dashboard", "staff": "staff_dashboard", "admin": "admin_dashboard"}
USER_TABLE = {"student": "students", "staff": "staff", "admin": "admin"}


def csrf_token():
    if "_csrf" not in session:
        session["_csrf"] = secrets.token_hex(24)
    return session["_csrf"]


@app.context_processor
def inject_globals():
    return dict(csrf_token=csrf_token, STATUSES=STATUSES, PRIORITIES=PRIORITIES,
                DEPARTMENTS=DEPARTMENTS, home_endpoint=HOME_ENDPOINT)


@app.template_filter("slug")
def slug_filter(value):
    return str(value or "").lower().replace(" ", "-")


@app.before_request
def guard():
    if request.path.startswith("/static/uploads/"):
        abort(404)  # uploads are served only through the authorised /uploads route
    if request.method == "POST":
        token = session.get("_csrf")
        sent = request.form.get("csrf_token", "")
        if not token or not secrets.compare_digest(token, sent):
            abort(400)
    # Re-validate the logged-in account on every request
    g.role = session.get("role")
    g.user = None
    if g.role in USER_TABLE:
        user = query(f"SELECT * FROM {USER_TABLE[g.role]} WHERE id = ?", (session.get("user_id"),), one=True)
        if user is None or ("is_active" in user.keys() and not user["is_active"]):
            session.clear()
            g.role = None
        else:
            g.user = user


@app.after_request
def secure_headers(resp):
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "SAMEORIGIN"
    if g.get("role"):
        resp.headers["Cache-Control"] = "no-store"
    return resp


def login_required(*roles):
    def decorator(view):
        @wraps(view)
        def wrapper(*args, **kwargs):
            if not g.get("role"):
                flash("Please log in to continue.", "warning")
                return redirect(url_for(LOGIN_ENDPOINT[roles[0]]))
            if g.role not in roles:
                abort(403)
            return view(*args, **kwargs)
        return wrapper
    return decorator


def start_session(role, user):
    session.clear()
    session.permanent = True
    session["role"] = role
    session["user_id"] = user["id"]
    session["name"] = user["name"]
    csrf_token()


def validate_password(pw):
    if len(pw) < 8 or len(pw) > 64:
        return "Password must be 8-64 characters long."
    if not re.search(r"[A-Za-z]", pw) or not re.search(r"\d", pw):
        return "Password must contain at least one letter and one digit."
    return None


def detect_image_type(head):
    if head.startswith(b"\x89PNG\r\n\x1a\n"):
        return "png"
    if head.startswith(b"\xff\xd8\xff"):
        return "jpg"
    if head[:6] in (b"GIF87a", b"GIF89a"):
        return "gif"
    if head[:4] == b"RIFF" and head[8:12] == b"WEBP":
        return "webp"
    return None


def save_image(file_storage):
    """Returns (stored_filename | None, error | None)."""
    if not file_storage or not file_storage.filename:
        return None, None
    head = file_storage.stream.read(16)
    file_storage.stream.seek(0)
    kind = detect_image_type(head)
    if kind is None:
        return None, "Only real PNG, JPG, GIF or WEBP images are allowed."
    name = f"{secrets.token_hex(16)}.{kind}"
    file_storage.save(os.path.join(UPLOAD_FOLDER, name))
    return name, None


def remove_image(name):
    if name:
        try:
            os.remove(os.path.join(UPLOAD_FOLDER, name))
        except OSError:
            pass


def clean(value, limit=None):
    value = (value or "").strip()
    return value[:limit] if limit else value


# --------------------------------------------------------------------------
# Error handlers
# --------------------------------------------------------------------------
def error_page(code, title, message):
    return render_template("error.html", code=code, title=title, message=message), code


@app.errorhandler(400)
def err400(_e):
    return error_page(400, "Request rejected", "Your session may have expired. Go back, refresh the page and try again.")


@app.errorhandler(403)
def err403(_e):
    return error_page(403, "Access denied", "You do not have permission to open this page.")


@app.errorhandler(404)
def err404(_e):
    return error_page(404, "Page not found", "The page or complaint you asked for does not exist.")


@app.errorhandler(413)
def err413(_e):
    return error_page(413, "File too large", f"Uploaded files must be smaller than {MAX_UPLOAD_MB} MB.")


# --------------------------------------------------------------------------
# Public + authentication routes
# --------------------------------------------------------------------------
@app.route("/")
def index():
    return render_template("index.html")


@app.route("/register", methods=["GET", "POST"])
def register():
    form = {}
    if request.method == "POST":
        form = {k: clean(request.form.get(k), 120) for k in ("name", "roll_no", "email", "department")}
        pw = request.form.get("password", "")
        confirm = request.form.get("confirm_password", "")
        form["email"] = form["email"].lower()
        form["roll_no"] = form["roll_no"].upper()
        errors = []
        if not NAME_RE.match(form["name"]):
            errors.append("Enter a valid full name (letters only, 2-60 characters).")
        if not ROLL_RE.match(form["roll_no"]):
            errors.append("Roll number must be 3-20 characters (letters, digits, - or /).")
        if not EMAIL_RE.match(form["email"]):
            errors.append("Enter a valid email address.")
        if form["department"] not in STUDENT_BRANCHES:
            errors.append("Select your department.")
        pw_error = validate_password(pw)
        if pw_error:
            errors.append(pw_error)
        if pw != confirm:
            errors.append("Passwords do not match.")
        if not errors:
            if query("SELECT 1 FROM students WHERE email = ?", (form["email"],), one=True):
                errors.append("An account with this email already exists.")
            if query("SELECT 1 FROM students WHERE roll_no = ?", (form["roll_no"],), one=True):
                errors.append("An account with this roll number already exists.")
        if not errors:
            try:
                db = get_db()
                db.execute(
                    "INSERT INTO students (name, roll_no, email, department, password_hash, created_at) "
                    "VALUES (?,?,?,?,?,?)",
                    (form["name"], form["roll_no"], form["email"], form["department"],
                     generate_password_hash(pw), now()))
                db.commit()
                flash("Registration successful! Please log in.", "success")
                return redirect(url_for("login"))
            except sqlite3.IntegrityError:
                errors.append("That email or roll number is already registered.")
        for e in errors:
            flash(e, "danger")
    return render_template("register.html", form=form, branches=STUDENT_BRANCHES)


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        email = clean(request.form.get("email"), 120).lower()
        pw = request.form.get("password", "")
        user = query("SELECT * FROM students WHERE email = ?", (email,), one=True)
        if user and check_password_hash(user["password_hash"], pw):
            if not user["is_active"]:
                flash("Your account has been deactivated. Contact the administrator.", "danger")
            else:
                start_session("student", user)
                flash(f"Welcome back, {user['name']}!", "success")
                return redirect(url_for("student_dashboard"))
        else:
            flash("Invalid email or password.", "danger")
    return render_template("login.html")


@app.route("/staff/login", methods=["GET", "POST"])
def staff_login():
    if request.method == "POST":
        email = clean(request.form.get("email"), 120).lower()
        pw = request.form.get("password", "")
        user = query("SELECT * FROM staff WHERE email = ?", (email,), one=True)
        if user and check_password_hash(user["password_hash"], pw):
            if not user["is_active"]:
                flash("Your staff account is deactivated. Contact the administrator.", "danger")
            else:
                start_session("staff", user)
                flash(f"Welcome, {user['name']}!", "success")
                return redirect(url_for("staff_dashboard"))
        else:
            flash("Invalid staff email or password.", "danger")
    return render_template("staff_login.html")


@app.route("/admin/login", methods=["GET", "POST"])
def admin_login():
    if request.method == "POST":
        username = clean(request.form.get("username"), 60)
        pw = request.form.get("password", "")
        user = query("SELECT * FROM admin WHERE username = ?", (username,), one=True)
        if user and check_password_hash(user["password_hash"], pw):
            start_session("admin", user)
            flash("Welcome, Administrator.", "success")
            return redirect(url_for("admin_dashboard"))
        flash("Invalid admin username or password.", "danger")
    return render_template("admin_login.html")


@app.route("/logout", methods=["POST"])
def logout():
    role = session.get("role", "student")
    session.clear()
    flash("You have been logged out securely.", "info")
    return redirect(url_for(LOGIN_ENDPOINT.get(role, "login")))


# --------------------------------------------------------------------------
# Complaint helpers
# --------------------------------------------------------------------------
BASE_SELECT = """
SELECT c.*, cat.name AS category_name, s.name AS student_name, s.roll_no AS roll_no,
       s.email AS student_email, s.department AS student_branch, st.name AS staff_name
FROM complaints c
JOIN categories cat ON cat.id = c.category_id
JOIN students s ON s.id = c.student_id
LEFT JOIN staff st ON st.id = c.assigned_staff_id
"""


def new_complaint_id():
    while True:
        cid = f"SC{datetime.now():%y%m%d}-{secrets.token_hex(3).upper()}"
        if not query("SELECT 1 FROM complaints WHERE complaint_id = ?", (cid,), one=True):
            return cid


def log_update(db, complaint_pk, old_status, new_status, remarks, department=None):
    db.execute(
        "INSERT INTO complaint_updates (complaint_id, updated_by_role, updated_by_name, old_status, "
        "new_status, department, remarks, created_at) VALUES (?,?,?,?,?,?,?,?)",
        (complaint_pk, g.role, g.user["name"], old_status, new_status, department, remarks, now()))


def filtered_complaints(args, dated=False):
    where, params = [], []
    q = clean(args.get("q"), 40).upper()
    if q:
        where.append("c.complaint_id LIKE ?")
        params.append(f"%{q}%")
    cat = args.get("category", "")
    if cat.isdigit():
        where.append("c.category_id = ?")
        params.append(int(cat))
    if args.get("department") in DEPARTMENTS:
        where.append("c.department = ?")
        params.append(args["department"])
    if args.get("priority") in PRIORITIES:
        where.append("c.priority = ?")
        params.append(args["priority"])
    view = args.get("view")
    if view == "pending":
        where.append("c.status = 'Pending'")
    elif view == "completed":
        where.append("c.status = 'Resolved'")
    elif args.get("status") in STATUSES:
        where.append("c.status = ?")
        params.append(args["status"])
    if dated:
        for key, op in (("date_from", ">="), ("date_to", "<=")):
            val = args.get(key, "")
            if re.match(r"^\d{4}-\d{2}-\d{2}$", val):
                where.append(f"date(c.created_at) {op} ?")
                params.append(val)
    sql = BASE_SELECT + (" WHERE " + " AND ".join(where) if where else "") + " ORDER BY c.id DESC"
    return query(sql, params)


def status_counts(where="", params=()):
    counts = {s: 0 for s in STATUSES}
    for r in query(f"SELECT status, COUNT(*) AS n FROM complaints {where} GROUP BY status", params):
        counts[r["status"]] = r["n"]
    counts["Total"] = sum(counts.values())
    return counts


def fetch_complaint_or_404(cid):
    row = query(BASE_SELECT + " WHERE c.complaint_id = ?", (cid.upper(),), one=True)
    if row is None:
        abort(404)
    if g.role == "student" and row["student_id"] != g.user["id"]:
        abort(404)  # do not reveal that other students' complaints exist
    return row


# --------------------------------------------------------------------------
# Student module
# --------------------------------------------------------------------------
@app.route("/student/dashboard")
@login_required("student")
def student_dashboard():
    uid = g.user["id"]
    counts = status_counts("WHERE student_id = ?", (uid,))
    recent = query(BASE_SELECT + " WHERE c.student_id = ? ORDER BY c.id DESC LIMIT 5", (uid,))
    return render_template("student_dashboard.html", counts=counts, recent=recent)


@app.route("/complaint", methods=["GET", "POST"])
@login_required("student")
def submit_complaint():
    categories = query("SELECT * FROM categories ORDER BY id")
    form = {}
    if request.method == "POST":
        form = {k: clean(request.form.get(k), 2000) for k in
                ("category_id", "title", "description", "location", "room", "priority")}
        errors = []
        category = None
        if form["category_id"].isdigit():
            category = query("SELECT * FROM categories WHERE id = ?", (int(form["category_id"]),), one=True)
        if category is None:
            errors.append("Select a valid complaint category.")
        if not 5 <= len(form["title"]) <= 120:
            errors.append("Title must be 5-120 characters.")
        if not 15 <= len(form["description"]) <= 2000:
            errors.append("Description must be 15-2000 characters.")
        if form["location"] not in LOCATIONS:
            errors.append("Select a valid location.")
        if len(form["room"]) > 60:
            errors.append("Room / specific place is too long (max 60 characters).")
        if form["priority"] not in PRIORITIES:
            errors.append("Select a valid priority.")
        image_name = None
        if not errors:
            image_name, img_err = save_image(request.files.get("image"))
            if img_err:
                errors.append(img_err)
        if errors:
            for e in errors:
                flash(e, "danger")
        else:
            location = form["location"] + (f" - {form['room']}" if form["room"] else "")
            cid = new_complaint_id()
            ts = now()
            db = get_db()
            try:
                cur = db.execute(
                    "INSERT INTO complaints (complaint_id, student_id, category_id, title, description, "
                    "location, image, priority, status, department, created_at, updated_at) "
                    "VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                    (cid, g.user["id"], category["id"], form["title"], form["description"], location,
                     image_name, form["priority"], "Pending", category["default_department"], ts, ts))
                log_update(db, cur.lastrowid, None, "Pending", "Complaint submitted by student.",
                           category["default_department"])
                db.commit()
            except sqlite3.IntegrityError:
                db.rollback()
                remove_image(image_name)
                flash("Could not save the complaint. Please try again.", "danger")
                return render_template("complaint.html", categories=categories, form=form,
                                       locations=LOCATIONS)
            flash(f"Complaint submitted successfully! Your complaint ID is {cid}.", "success")
            return redirect(url_for("complaint_details", cid=cid))
    return render_template("complaint.html", categories=categories, form=form, locations=LOCATIONS)


@app.route("/my-complaints")
@login_required("student")
def my_complaints():
    where, params = ["c.student_id = ?"], [g.user["id"]]
    status = request.args.get("status", "")
    if status in STATUSES:
        where.append("c.status = ?")
        params.append(status)
    q = clean(request.args.get("q"), 40)
    if q:
        where.append("(c.complaint_id LIKE ? OR c.title LIKE ?)")
        params += [f"%{q.upper()}%", f"%{q}%"]
    rows = query(BASE_SELECT + " WHERE " + " AND ".join(where) + " ORDER BY c.id DESC", params)
    return render_template("my_complaints.html", complaints=rows, status=status, q=q)


@app.route("/track", methods=["GET"])
@login_required("student")
def track_complaint():
    cid = clean(request.args.get("cid"), 40).upper()
    complaint, updates, searched = None, [], bool(cid)
    if cid:
        complaint = query(BASE_SELECT + " WHERE c.complaint_id = ? AND c.student_id = ?",
                          (cid, g.user["id"]), one=True)
        if complaint:
            updates = query("SELECT * FROM complaint_updates WHERE complaint_id = ? ORDER BY id",
                            (complaint["id"],))
        else:
            flash("No complaint with that ID was found in your account.", "warning")
    return render_template("track_complaint.html", complaint=complaint, updates=updates,
                           cid=cid, searched=searched)


# --------------------------------------------------------------------------
# Shared complaint views
# --------------------------------------------------------------------------
@app.route("/complaint/<cid>")
@login_required("student", "staff", "admin")
def complaint_details(cid):
    complaint = fetch_complaint_or_404(cid)
    updates = query("SELECT * FROM complaint_updates WHERE complaint_id = ? ORDER BY id", (complaint["id"],))
    staff_list = query("SELECT id, name, department FROM staff WHERE is_active = 1 ORDER BY name") \
        if g.role == "admin" else []
    return render_template("complaint_details.html", c=complaint, updates=updates, staff_list=staff_list)


@app.route("/uploads/<path:filename>")
@login_required("student", "staff", "admin")
def uploaded_file(filename):
    row = query("SELECT student_id FROM complaints WHERE image = ?", (filename,), one=True)
    if row is None:
        abort(404)
    if g.role == "student" and row["student_id"] != g.user["id"]:
        abort(403)
    return send_from_directory(UPLOAD_FOLDER, filename)


@app.route("/complaint/<cid>/update", methods=["POST"])
@login_required("staff", "admin")
def update_complaint(cid):
    c = fetch_complaint_or_404(cid)
    status = request.form.get("status_override") or request.form.get("status", "")
    remarks = clean(request.form.get("remarks"), 1000)
    department = request.form.get("department", c["department"])
    priority = request.form.get("priority", c["priority"])
    errors = []
    if status not in STATUSES:
        errors.append("Select a valid status.")
    if department not in DEPARTMENTS:
        errors.append("Select a valid department.")
    if priority not in PRIORITIES:
        errors.append("Select a valid priority.")
    if status in ("Resolved", "Rejected") and not remarks:
        errors.append(f"Please add remarks explaining why the complaint is {status.lower()}.")
    if errors:
        for e in errors:
            flash(e, "danger")
        return redirect(url_for("complaint_details", cid=c["complaint_id"]))

    ts = now()
    resolved_at = ts if status == "Resolved" else None
    assigned = c["assigned_staff_id"]
    if g.role == "staff" and assigned is None:
        assigned = g.user["id"]  # first staff member to act takes ownership
    db = get_db()
    db.execute(
        "UPDATE complaints SET status=?, department=?, priority=?, remarks=?, assigned_staff_id=?, "
        "updated_at=?, resolved_at=? WHERE id=?",
        (status, department, priority, remarks or c["remarks"], assigned, ts, resolved_at, c["id"]))
    note = remarks
    if department != c["department"]:
        note = (note + " " if note else "") + f"[Assigned to {department} department]"
    log_update(db, c["id"], c["status"], status, note or "Status updated.", department)
    db.commit()
    flash(f"Complaint {c['complaint_id']} updated to {status}.", "success")
    return redirect(url_for("complaint_details", cid=c["complaint_id"]))


@app.route("/complaint/<cid>/assign", methods=["POST"])
@login_required("admin")
def assign_complaint(cid):
    c = fetch_complaint_or_404(cid)
    staff_id = request.form.get("staff_id", "")
    db = get_db()
    if staff_id == "":
        db.execute("UPDATE complaints SET assigned_staff_id = NULL, updated_at = ? WHERE id = ?", (now(), c["id"]))
        log_update(db, c["id"], c["status"], c["status"], "Staff assignment removed by admin.", c["department"])
        msg = "Staff assignment removed."
    else:
        staff = query("SELECT * FROM staff WHERE id = ? AND is_active = 1", (staff_id,), one=True) \
            if staff_id.isdigit() else None
        if staff is None:
            flash("Select a valid active staff member.", "danger")
            return redirect(url_for("complaint_details", cid=c["complaint_id"]))
        db.execute("UPDATE complaints SET assigned_staff_id = ?, department = ?, updated_at = ? WHERE id = ?",
                   (staff["id"], staff["department"], now(), c["id"]))
        log_update(db, c["id"], c["status"], c["status"],
                   f"Assigned to {staff['name']} ({staff['department']}).", staff["department"])
        msg = f"Complaint assigned to {staff['name']}."
    db.commit()
    flash(msg, "success")
    return redirect(url_for("complaint_details", cid=c["complaint_id"]))


# --------------------------------------------------------------------------
# Staff module
# --------------------------------------------------------------------------
@app.route("/staff/dashboard")
@login_required("staff")
def staff_dashboard():
    complaints = filtered_complaints(request.args)
    counts = status_counts()
    categories = query("SELECT * FROM categories ORDER BY name")
    mine = query("SELECT COUNT(*) AS n FROM complaints WHERE assigned_staff_id = ?",
                 (g.user["id"],), one=True)["n"]
    return render_template("staff_dashboard.html", complaints=complaints, counts=counts,
                           categories=categories, mine=mine, f=request.args)


# --------------------------------------------------------------------------
# Admin module
# --------------------------------------------------------------------------
@app.route("/admin/dashboard")
@login_required("admin")
def admin_dashboard():
    counts = status_counts()
    totals = {
        "students": query("SELECT COUNT(*) AS n FROM students", one=True)["n"],
        "staff": query("SELECT COUNT(*) AS n FROM staff", one=True)["n"],
    }
    by_category = [dict(r) for r in query(
        "SELECT cat.name AS label, COUNT(c.id) AS n FROM categories cat "
        "LEFT JOIN complaints c ON c.category_id = cat.id GROUP BY cat.id ORDER BY cat.id")]
    monthly = [dict(r) for r in query(
        "SELECT substr(created_at,1,7) AS label, COUNT(*) AS n FROM complaints "
        "GROUP BY label ORDER BY label DESC LIMIT 6")][::-1]
    performance = query(
        "SELECT s.id, s.name, s.department, COUNT(c.id) AS assigned, "
        "COALESCE(SUM(c.status='Resolved'),0) AS resolved, "
        "COALESCE(SUM(c.status='In Progress'),0) AS in_progress, "
        "COALESCE(SUM(c.status='Pending'),0) AS pending, "
        "ROUND(AVG(CASE WHEN c.status='Resolved' THEN (julianday(c.resolved_at)-julianday(c.created_at))*24 END),1) AS avg_hours "
        "FROM staff s LEFT JOIN complaints c ON c.assigned_staff_id = s.id GROUP BY s.id ORDER BY resolved DESC, s.name")
    recent = query(BASE_SELECT + " ORDER BY c.id DESC LIMIT 8")
    unassigned = query("SELECT COUNT(*) AS n FROM complaints WHERE assigned_staff_id IS NULL "
                       "AND status IN ('Pending','In Progress')", one=True)["n"]
    return render_template("admin_dashboard.html", counts=counts, totals=totals, by_category=by_category,
                           monthly=monthly, performance=performance, recent=recent, unassigned=unassigned)


# ---- staff accounts ----
def read_staff_form(form, staff_id=None, password_required=True):
    data = {"name": clean(form.get("name"), 60), "email": clean(form.get("email"), 120).lower(),
            "department": form.get("department", ""), "password": form.get("password", ""),
            "is_active": 1 if form.get("is_active") else 0}
    errors = []
    if not NAME_RE.match(data["name"]):
        errors.append("Enter a valid staff name (letters only, 2-60 characters).")
    if not EMAIL_RE.match(data["email"]):
        errors.append("Enter a valid staff email address.")
    if data["department"] not in DEPARTMENTS:
        errors.append("Select a valid department.")
    if password_required or data["password"]:
        pw_err = validate_password(data["password"])
        if pw_err:
            errors.append(pw_err)
    if not errors:
        dup = query("SELECT id FROM staff WHERE email = ?", (data["email"],), one=True)
        if dup and dup["id"] != staff_id:
            errors.append("A staff member with this email already exists.")
    return data, errors


@app.route("/admin/staff")
@login_required("admin")
def manage_staff():
    rows = query("SELECT s.*, (SELECT COUNT(*) FROM complaints c WHERE c.assigned_staff_id = s.id) AS assigned "
                 "FROM staff s ORDER BY s.name")
    return render_template("manage_staff.html", staff=rows)


@app.route("/admin/staff/add", methods=["POST"])
@login_required("admin")
def add_staff():
    data, errors = read_staff_form(request.form)
    if errors:
        for e in errors:
            flash(e, "danger")
    else:
        try:
            db = get_db()
            db.execute("INSERT INTO staff (name, email, department, password_hash, is_active, created_at) "
                       "VALUES (?,?,?,?,?,?)",
                       (data["name"], data["email"], data["department"],
                        generate_password_hash(data["password"]), 1, now()))
            db.commit()
            flash(f"Staff account created for {data['name']}.", "success")
        except sqlite3.IntegrityError:
            flash("A staff member with this email already exists.", "danger")
    return redirect(url_for("manage_staff"))


@app.route("/admin/staff/<int:staff_id>/edit", methods=["POST"])
@login_required("admin")
def edit_staff(staff_id):
    if not query("SELECT 1 FROM staff WHERE id = ?", (staff_id,), one=True):
        abort(404)
    data, errors = read_staff_form(request.form, staff_id=staff_id, password_required=False)
    if errors:
        for e in errors:
            flash(e, "danger")
    else:
        db = get_db()
        try:
            db.execute("UPDATE staff SET name=?, email=?, department=?, is_active=? WHERE id=?",
                       (data["name"], data["email"], data["department"], data["is_active"], staff_id))
            if data["password"]:
                db.execute("UPDATE staff SET password_hash=? WHERE id=?",
                           (generate_password_hash(data["password"]), staff_id))
            db.commit()
            flash("Staff account updated.", "success")
        except sqlite3.IntegrityError:
            flash("A staff member with this email already exists.", "danger")
    return redirect(url_for("manage_staff"))


@app.route("/admin/staff/<int:staff_id>/delete", methods=["POST"])
@login_required("admin")
def delete_staff(staff_id):
    row = query("SELECT name FROM staff WHERE id = ?", (staff_id,), one=True)
    if not row:
        abort(404)
    db = get_db()
    db.execute("DELETE FROM staff WHERE id = ?", (staff_id,))  # assigned complaints become unassigned
    db.commit()
    flash(f"Staff account '{row['name']}' removed. Their complaints are now unassigned.", "success")
    return redirect(url_for("manage_staff"))


# ---- student accounts ----
@app.route("/admin/students")
@login_required("admin")
def manage_students():
    q = clean(request.args.get("q"), 60)
    sql = ("SELECT s.*, (SELECT COUNT(*) FROM complaints c WHERE c.student_id = s.id) AS complaints "
           "FROM students s")
    params = []
    if q:
        sql += " WHERE s.name LIKE ? OR s.email LIKE ? OR s.roll_no LIKE ?"
        params = [f"%{q}%"] * 3
    rows = query(sql + " ORDER BY s.name", params)
    return render_template("manage_students.html", students=rows, q=q)


@app.route("/admin/students/<int:student_id>/toggle", methods=["POST"])
@login_required("admin")
def toggle_student(student_id):
    row = query("SELECT * FROM students WHERE id = ?", (student_id,), one=True)
    if not row:
        abort(404)
    db = get_db()
    db.execute("UPDATE students SET is_active = ? WHERE id = ?", (0 if row["is_active"] else 1, student_id))
    db.commit()
    flash(f"{row['name']} has been {'deactivated' if row['is_active'] else 'activated'}.", "success")
    return redirect(url_for("manage_students"))


@app.route("/admin/students/<int:student_id>/reset-password", methods=["POST"])
@login_required("admin")
def reset_student_password(student_id):
    row = query("SELECT * FROM students WHERE id = ?", (student_id,), one=True)
    if not row:
        abort(404)
    temp = secrets.token_hex(4) + "Aa1"
    db = get_db()
    db.execute("UPDATE students SET password_hash = ? WHERE id = ?", (generate_password_hash(temp), student_id))
    db.commit()
    flash(f"Temporary password for {row['name']}: {temp} (share it securely; shown only once).", "info")
    return redirect(url_for("manage_students"))


@app.route("/admin/students/<int:student_id>/delete", methods=["POST"])
@login_required("admin")
def delete_student(student_id):
    row = query("SELECT * FROM students WHERE id = ?", (student_id,), one=True)
    if not row:
        abort(404)
    images = [r["image"] for r in query("SELECT image FROM complaints WHERE student_id = ?", (student_id,))]
    db = get_db()
    db.execute("DELETE FROM students WHERE id = ?", (student_id,))  # cascades to complaints and updates
    db.commit()
    for img in images:
        remove_image(img)
    flash(f"Student '{row['name']}' and their complaints were deleted.", "success")
    return redirect(url_for("manage_students"))


# ---- categories ----
@app.route("/admin/categories")
@login_required("admin")
def manage_categories():
    rows = query("SELECT cat.*, (SELECT COUNT(*) FROM complaints c WHERE c.category_id = cat.id) AS complaints "
                 "FROM categories cat ORDER BY cat.id")
    return render_template("manage_categories.html", categories=rows)


@app.route("/admin/categories/add", methods=["POST"])
@login_required("admin")
def add_category():
    name = clean(request.form.get("name"), 60)
    dept = request.form.get("default_department", "")
    if not 3 <= len(name) <= 60 or dept not in DEPARTMENTS:
        flash("Enter a category name (3-60 characters) and choose a department.", "danger")
    elif query("SELECT 1 FROM categories WHERE lower(name) = lower(?)", (name,), one=True):
        flash("That category already exists.", "danger")
    else:
        db = get_db()
        db.execute("INSERT INTO categories (name, default_department) VALUES (?,?)", (name, dept))
        db.commit()
        flash("Category added.", "success")
    return redirect(url_for("manage_categories"))


@app.route("/admin/categories/<int:cat_id>/edit", methods=["POST"])
@login_required("admin")
def edit_category(cat_id):
    if not query("SELECT 1 FROM categories WHERE id = ?", (cat_id,), one=True):
        abort(404)
    name = clean(request.form.get("name"), 60)
    dept = request.form.get("default_department", "")
    dup = query("SELECT id FROM categories WHERE lower(name) = lower(?)", (name,), one=True)
    if not 3 <= len(name) <= 60 or dept not in DEPARTMENTS:
        flash("Enter a category name (3-60 characters) and choose a department.", "danger")
    elif dup and dup["id"] != cat_id:
        flash("Another category already uses that name.", "danger")
    else:
        db = get_db()
        db.execute("UPDATE categories SET name = ?, default_department = ? WHERE id = ?", (name, dept, cat_id))
        db.commit()
        flash("Category updated.", "success")
    return redirect(url_for("manage_categories"))


@app.route("/admin/categories/<int:cat_id>/delete", methods=["POST"])
@login_required("admin")
def delete_category(cat_id):
    row = query("SELECT * FROM categories WHERE id = ?", (cat_id,), one=True)
    if not row:
        abort(404)
    if query("SELECT 1 FROM complaints WHERE category_id = ?", (cat_id,), one=True):
        flash("This category has complaints and cannot be deleted. Rename it instead.", "danger")
    else:
        db = get_db()
        db.execute("DELETE FROM categories WHERE id = ?", (cat_id,))
        db.commit()
        flash(f"Category '{row['name']}' deleted.", "success")
    return redirect(url_for("manage_categories"))


# ---- reports ----
@app.route("/admin/reports")
@login_required("admin")
def admin_reports():
    rows = filtered_complaints(request.args, dated=True)
    categories = query("SELECT * FROM categories ORDER BY name")
    summary = {s: 0 for s in STATUSES}
    for r in rows:
        summary[r["status"]] += 1
    return render_template("admin_reports.html", complaints=rows, categories=categories,
                           summary=summary, f=request.args)


def csv_safe(value):
    value = "" if value is None else str(value)
    return "'" + value if value[:1] in ("=", "+", "-", "@") else value


@app.route("/admin/reports/export")
@login_required("admin")
def export_report():
    rows = filtered_complaints(request.args, dated=True)
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["Complaint ID", "Title", "Category", "Location", "Priority", "Status", "Department",
                "Assigned Staff", "Student", "Roll No", "Submitted", "Resolved", "Remarks"])
    for r in rows:
        w.writerow([csv_safe(x) for x in (
            r["complaint_id"], r["title"], r["category_name"], r["location"], r["priority"], r["status"],
            r["department"], r["staff_name"] or "Unassigned", r["student_name"], r["roll_no"],
            r["created_at"], r["resolved_at"] or "", r["remarks"] or "")])
    filename = f"complaint_report_{datetime.now():%Y%m%d_%H%M}.csv"
    return Response(buf.getvalue(), mimetype="text/csv",
                    headers={"Content-Disposition": f"attachment; filename={filename}"})


init_db()

if __name__ == "__main__":
    app.run(debug=True)
