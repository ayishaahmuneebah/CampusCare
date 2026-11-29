# Smart Campus – Student Complaint Management Portal

Flask + SQLite + HTML/CSS/JavaScript. Three roles: Student, Staff, Admin.

## 1. Open in VS Code
1. Unzip `smart-campus-complaint-portal.zip`.
2. VS Code → **File → Open Folder…** → choose the `smart-campus-complaint-portal` folder.
3. Open the integrated terminal: **Terminal → New Terminal**.

The folder already has every file in the right place:

```
smart-campus-complaint-portal/
├── app.py                  <- all Flask routes, DB schema, security
├── database.db             <- SQLite DB (auto-created/seeded on first run)
├── requirements.txt
├── static/
│   ├── style.css
│   ├── script.js
│   └── uploads/            <- evidence images (served only to authorised users)
└── templates/
    ├── base.html, _macros.html, error.html      (shared layout, helpers)
    ├── index.html, login.html, register.html
    ├── student_dashboard.html, complaint.html, my_complaints.html, track_complaint.html
    ├── staff_login.html, staff_dashboard.html
    ├── admin_login.html, admin_dashboard.html
    ├── manage_staff.html, manage_students.html
    ├── manage_categories.html, admin_reports.html
    └── complaint_details.html
```

## 2. Install and run

Windows (PowerShell):
```
python -m venv venv
venv\Scripts\activate
pip install -r requirements.txt
python app.py
```
macOS / Linux:
```
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
python app.py
```
Open **http://127.0.0.1:5000** in your browser.
(If PowerShell blocks activation: `Set-ExecutionPolicy -Scope Process Bypass`.)

To reset all data, stop the server, delete `database.db`, and run `python app.py` again.

## 3. Default accounts
| Role    | Login                | Password   | URL            |
|---------|----------------------|------------|----------------|
| Admin   | `admin`              | `Admin@123`| /admin/login   |
| Staff   | `staff@campus.edu`   | `Staff@123`| /staff/login   |
| Staff   | `it@campus.edu`      | `Staff@123`| /staff/login   |
| Student | register at /register|            | /login         |

**Change these passwords** (Admin → Manage Staff → Edit) before real use.

## 4. Try the workflow
1. Register a student → log in → **New Complaint** → submit (note the ID, e.g. `SC261128-A1B2C3`).
2. Log out, log in as staff → open the complaint → set **In Progress** → later **Mark as Resolved** with remarks.
3. Log in as the student → **Track Complaint** → see status, history and staff response.
4. Log in as admin → charts, staff performance, assign complaints, manage staff/students/categories, download CSV reports.

## 5. Security features
Password hashing (PBKDF2 via Werkzeug) · session login with role checks on every route · CSRF token on every POST ·
students can only see their own complaints/images · uploads validated by file signature (PNG/JPG/GIF/WEBP, 5 MB max),
renamed randomly and served only through an authorised route · parameterised SQL everywhere · input validation ·
deactivated/deleted accounts are logged out immediately · CSV export guards against spreadsheet formula injection.

## 6. Production notes
Set a `SECRET_KEY` environment variable (otherwise one is generated in `secret.key`), run with a WSGI server such as
`gunicorn app:app` instead of `debug=True`, and serve over HTTPS.
