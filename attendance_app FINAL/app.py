import sqlite3
import os
import uuid
import hashlib
from io import BytesIO
from datetime import date, timedelta
from functools import wraps

from flask import (
    Flask, render_template, request, redirect,
    session, flash, send_file, send_from_directory
)
from markupsafe import escape
from werkzeug.utils import secure_filename

from openpyxl import Workbook
from openpyxl.styles import Font, PatternFill, Border, Side, Alignment


# =========================================================
# FLASK APP
# =========================================================

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY", "change-this-secret-key")

DATABASE = "attendance.db"
ALLOWED_IMAGES = {"png", "jpg", "jpeg", "gif", "webp"}

# Same match rule used everywhere for teacher branch/year scope
SCOPE = (
    "LOWER(TRIM({a}branch)) = LOWER(TRIM(?)) "
    "AND LOWER(TRIM({a}year)) = LOWER(TRIM(?))"
)


def scope(alias=""):
    prefix = alias + "." if alias else ""
    return SCOPE.format(a=prefix)


# =========================================================
# PASSWORDS
# =========================================================

def hash_pw(password):
    return hashlib.sha256(password.encode("utf-8")).hexdigest()


def check_pw(stored, given):
    """Returns (is_valid, needs_upgrade_to_hash)."""
    if stored is None:
        return False, False
    if stored == hash_pw(given):
        return True, False
    if stored == given:
        return True, True
    return False, False


# =========================================================
# DATABASE
# =========================================================

def get_db():
    conn = sqlite3.connect(DATABASE)
    conn.row_factory = sqlite3.Row
    return conn


def scalar(conn, sql, params=()):
    return conn.execute(sql, params).fetchone()[0]


def add_column_if_missing(conn, table, column, column_type):
    cols = {r["name"] for r in conn.execute(f"PRAGMA table_info({table})")}
    if column not in cols:
        conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} {column_type}")


def init_db():
    conn = get_db()

    conn.execute("""
        CREATE TABLE IF NOT EXISTS admins (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT,
            email TEXT UNIQUE,
            phone TEXT UNIQUE,
            password TEXT
        )""")
    conn.execute("""
        CREATE TABLE IF NOT EXISTS students (
            roll TEXT, name TEXT, branch TEXT, year TEXT,
            password TEXT, admin_id INTEGER, teacher TEXT
        )""")
    conn.execute("""
        CREATE TABLE IF NOT EXISTS teachers (
            username TEXT, password TEXT, branch TEXT,
            year TEXT, admin_id INTEGER
        )""")
    conn.execute("""
        CREATE TABLE IF NOT EXISTS attendance (
            roll TEXT, name TEXT, date TEXT, status TEXT,
            admin_id INTEGER, teacher TEXT
        )""")
    conn.execute("""
        CREATE TABLE IF NOT EXISTS attendance_requests (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            roll TEXT, name TEXT, request_date TEXT,
            status TEXT DEFAULT 'Pending', admin_id INTEGER
        )""")
    conn.execute("""
        CREATE TABLE IF NOT EXISTS messages (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            roll TEXT, message TEXT, msg_date TEXT, admin_id INTEGER
        )""")
    conn.execute("""
        CREATE TABLE IF NOT EXISTS notices (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            title TEXT, message TEXT, poster TEXT,
            notice_date TEXT, admin_id INTEGER
        )""")
    conn.execute("""
        CREATE TABLE IF NOT EXISTS academic_calendar (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            date TEXT NOT NULL, day_type TEXT NOT NULL,
            description TEXT, created_by TEXT, admin_id INTEGER
        )""")
    conn.commit()

    # ---- migrations ----
    for table, column, ctype in [
        ("students", "admin_id", "INTEGER"),
        ("students", "teacher", "TEXT"),
        ("teachers", "admin_id", "INTEGER"),
        ("attendance", "admin_id", "INTEGER"),
        ("attendance", "teacher", "TEXT"),
        ("attendance_requests", "admin_id", "INTEGER"),
        ("messages", "admin_id", "INTEGER"),
        ("notices", "admin_id", "INTEGER"),
        ("academic_calendar", "admin_id", "INTEGER"),
    ]:
        add_column_if_missing(conn, table, column, ctype)
    conn.commit()

    # ---- single-admin ownership repair ----
    admin_tables = [
        "students", "teachers", "attendance", "attendance_requests",
        "messages", "notices", "academic_calendar"
    ]

    if scalar(conn, "SELECT COUNT(*) FROM admins") == 1:
        admin_id = conn.execute("SELECT id FROM admins LIMIT 1").fetchone()["id"]

        for table in admin_tables:
            conn.execute(
                f"UPDATE {table} SET admin_id=? WHERE admin_id IS NULL",
                (admin_id,)
            )

        conn.execute("""
            UPDATE attendance
            SET teacher=(
                SELECT s.teacher FROM students s
                WHERE s.roll=attendance.roll
                AND s.admin_id=attendance.admin_id
                LIMIT 1
            )
            WHERE teacher IS NULL
        """)

    # ---- backfill ownership from students ----
    for table in ("attendance_requests", "messages", "attendance"):
        conn.execute(f"""
            UPDATE {table}
            SET admin_id=(
                SELECT s.admin_id FROM students s
                WHERE s.roll={table}.roll AND s.admin_id IS NOT NULL
                LIMIT 1
            )
            WHERE admin_id IS NULL
        """)
    conn.commit()

    # ---- indexes ----
    for name, table, cols in [
        ("idx_students_admin", "students", "admin_id"),
        ("idx_students_admin_roll", "students", "admin_id, roll"),
        ("idx_teachers_admin", "teachers", "admin_id"),
        ("idx_attendance_admin", "attendance", "admin_id"),
        ("idx_attendance_admin_date", "attendance", "admin_id, date"),
        ("idx_requests_admin", "attendance_requests", "admin_id"),
        ("idx_messages_admin", "messages", "admin_id"),
        ("idx_notices_admin", "notices", "admin_id"),
        ("idx_calendar_admin", "academic_calendar", "admin_id"),
    ]:
        conn.execute(f"CREATE INDEX IF NOT EXISTS {name} ON {table}({cols})")

    conn.commit()
    conn.close()


init_db()


# =========================================================
# SESSION HELPERS
# =========================================================

def current_role():
    return session.get("role")


def current_admin_id():
    return session.get("admin_id")


def is_admin():
    return session.get("role") == "admin"


def is_teacher():
    return session.get("role") == "teacher"


def is_student():
    return session.get("role") == "student"


def teacher_scope_params():
    return (session.get("teacher_branch"), session.get("teacher_year"))


# =========================================================
# DECORATORS
# =========================================================

def login_required(f):
    """Staff only (admin or teacher)."""
    @wraps(f)
    def decorated(*args, **kwargs):
        if session.get("role") not in ("admin", "teacher"):
            return redirect("/")
        return f(*args, **kwargs)
    return decorated


def admin_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if session.get("role") != "admin":
            return "Access Denied"
        return f(*args, **kwargs)
    return decorated


def teacher_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if session.get("role") != "teacher":
            return "Access Denied"
        return f(*args, **kwargs)
    return decorated


def holiday_block_reason(conn, day, admin_id):
    """Returns a message if attendance is blocked on this day, else None."""
    if date.today().weekday() == 6:
        return "Today is Sunday."

    plan = conn.execute(
        """
        SELECT day_type, description FROM academic_calendar
        WHERE date=? AND admin_id=?
        """,
        (day, admin_id)
    ).fetchone()

    if plan and (plan["day_type"] or "").strip().lower() == "holiday":
        return "Today is a holiday: " + (plan["description"] or "Holiday")

    return None


def get_staff_student(conn, roll, admin_id):
    """Fetch a student the current staff member is allowed to access."""
    if is_teacher():
        return conn.execute(
            f"""
            SELECT * FROM students
            WHERE LOWER(TRIM(roll))=LOWER(TRIM(?))
            AND admin_id=? AND {scope()}
            """,
            (roll, admin_id, *teacher_scope_params())
        ).fetchone()

    return conn.execute(
        """
        SELECT * FROM students
        WHERE LOWER(TRIM(roll))=LOWER(TRIM(?)) AND admin_id=?
        """,
        (roll, admin_id)
    ).fetchone()


# =========================================================
# MAIN LOGIN
# =========================================================

@app.route("/", methods=["GET", "POST"])
def login():

    if request.method == "POST":

        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        conn = get_db()

        # ---------------- ADMIN ----------------
        admins_found = conn.execute(
            "SELECT * FROM admins WHERE LOWER(TRIM(name))=LOWER(TRIM(?))",
            (username,)
        ).fetchall()

        if len(admins_found) > 1:
            conn.close()
            return (
                "Multiple admin accounts use this name. "
                "Please contact the administrator."
            )

        if len(admins_found) == 1:
            admin = admins_found[0]
            valid, upgrade = check_pw(admin["password"], password)

            if valid:
                if upgrade:
                    conn.execute(
                        "UPDATE admins SET password=? WHERE id=?",
                        (hash_pw(password), admin["id"])
                    )
                    conn.commit()

                session.clear()
                session["role"] = "admin"
                session["admin_id"] = admin["id"]
                session["admin_name"] = admin["name"]
                session["user"] = admin["name"]
                session["is_admin"] = True

                conn.close()
                return redirect("/dashboard")

        # ---------------- TEACHER ----------------
        teachers_found = conn.execute(
            "SELECT * FROM teachers WHERE TRIM(username)=TRIM(?)",
            (username,)
        ).fetchall()

        if len(teachers_found) > 1:
            conn.close()
            return (
                "Multiple teacher accounts use this exact "
                "username. Please use a unique username."
            )

        if len(teachers_found) == 1:
            teacher = teachers_found[0]
            valid, upgrade = check_pw(teacher["password"], password)

            if not valid:
                conn.close()
                return "Invalid Login"

            if teacher["admin_id"] is None:
                conn.close()
                return "Teacher account is not assigned to an admin."

            if upgrade:
                conn.execute(
                    """
                    UPDATE teachers SET password=?
                    WHERE username=? AND admin_id=?
                    """,
                    (hash_pw(password), teacher["username"], teacher["admin_id"])
                )
                conn.commit()

            session.clear()
            session["role"] = "teacher"
            session["teacher"] = teacher["username"]
            session["teacher_branch"] = teacher["branch"]
            session["teacher_year"] = teacher["year"]
            session["teacher_admin_id"] = teacher["admin_id"]
            session["admin_id"] = teacher["admin_id"]
            session["user"] = teacher["username"]

            conn.close()
            return redirect("/dashboard")

        conn.close()
        return "Invalid Login"

    return render_template("login.html")


# =========================================================
# DASHBOARD
# =========================================================

@app.route("/dashboard")
@login_required
def dashboard():

    conn = get_db()
    today_str = str(date.today())
    admin_id = current_admin_id()

    teachers = []
    admin_name = None

    if is_teacher():
        branch, year = teacher_scope_params()
        teacher_name = session.get("teacher")

        total_students = scalar(
            conn,
            f"SELECT COUNT(*) FROM students WHERE admin_id=? AND {scope()}",
            (admin_id, branch, year)
        )

        def count_status(status):
            return scalar(
                conn,
                """
                SELECT COUNT(*) FROM attendance
                WHERE admin_id=? AND teacher=? AND date=? AND status=?
                """,
                (admin_id, teacher_name, today_str, status)
            )

        present_today = count_status("Present")
        absent_today = count_status("Absent")

        pending_requests = scalar(
            conn,
            f"""
            SELECT COUNT(*) FROM attendance_requests ar
            JOIN students s ON ar.roll=s.roll AND ar.admin_id=s.admin_id
            WHERE ar.admin_id=? AND ar.status='Pending' AND {scope('s')}
            """,
            (admin_id, branch, year)
        )

        total_teachers = 0

    else:
        admin_name = session.get("admin_name")

        teachers = conn.execute(
            """
            SELECT username, branch, year FROM teachers
            WHERE admin_id=? ORDER BY username
            """,
            (admin_id,)
        ).fetchall()

        total_students = scalar(
            conn, "SELECT COUNT(*) FROM students WHERE admin_id=?", (admin_id,)
        )

        def count_status(status):
            return scalar(
                conn,
                """
                SELECT COUNT(*) FROM attendance
                WHERE admin_id=? AND date=? AND status=?
                """,
                (admin_id, today_str, status)
            )

        present_today = count_status("Present")
        absent_today = count_status("Absent")

        pending_requests = scalar(
            conn,
            """
            SELECT COUNT(*) FROM attendance_requests
            WHERE admin_id=? AND status='Pending'
            """,
            (admin_id,)
        )

        total_teachers = scalar(
            conn, "SELECT COUNT(*) FROM teachers WHERE admin_id=?", (admin_id,)
        )

    conn.close()

    return render_template(
        "dashboard.html",
        total_students=total_students,
        total_teachers=total_teachers,
        present_today=present_today,
        absent_today=absent_today,
        pending_requests=pending_requests,
        today=today_str,
        admin_name=admin_name,
        teacher_name=session.get("teacher"),
        teacher_branch=session.get("teacher_branch"),
        teacher_year=session.get("teacher_year"),
        teachers=teachers
    )


# =========================================================
# ACADEMIC CALENDAR
# =========================================================

@app.route("/calendar", methods=["GET", "POST"])
@login_required
def calendar():

    conn = get_db()
    admin_id = current_admin_id()

    if request.method == "POST":

        start_date = request.form.get("start_date")
        end_date = request.form.get("end_date")
        day_type = request.form.get("day_type")
        description = request.form.get("description", "").strip()

        if not start_date or not end_date or not day_type:
            conn.close()
            flash("Please fill all required fields", "error")
            return redirect("/calendar")

        try:
            start = date.fromisoformat(start_date)
            end = date.fromisoformat(end_date)
        except ValueError:
            conn.close()
            flash("Invalid date", "error")
            return redirect("/calendar")

        if end < start:
            conn.close()
            flash("End date cannot be before start date", "error")
            return redirect("/calendar")

        dates = []
        d = start
        while d <= end:
            dates.append(d.isoformat())
            d += timedelta(days=1)

        placeholders = ",".join(["?"] * len(dates))

        existing = conn.execute(
            f"""
            SELECT date FROM academic_calendar
            WHERE admin_id=? AND date IN ({placeholders})
            """,
            [admin_id, *dates]
        ).fetchall()

        existing_dates = {r["date"] for r in existing}

        if existing_dates:
            conn.close()
            flash(
                "These dates already have calendar plans: "
                + ", ".join(sorted(existing_dates)),
                "error"
            )
            return redirect("/calendar")

        created_by = (
            session.get("teacher") if is_teacher() else session.get("admin_name")
        )

        for day in dates:
            conn.execute(
                """
                INSERT INTO academic_calendar
                (date, day_type, description, created_by, admin_id)
                VALUES (?, ?, ?, ?, ?)
                """,
                (day, day_type, description, created_by, admin_id)
            )

        conn.commit()
        conn.close()

        flash(f"Calendar plan added for {len(dates)} day(s)", "success")
        return redirect("/calendar")

    calendar_data = conn.execute(
        "SELECT * FROM academic_calendar WHERE admin_id=? ORDER BY date ASC",
        (admin_id,)
    ).fetchall()

    conn.close()

    return render_template("calendar.html", calendar_data=calendar_data)


@app.route("/delete_calendar/<int:id>")
@login_required
def delete_calendar(id):

    conn = get_db()

    result = conn.execute(
        "DELETE FROM academic_calendar WHERE id=? AND admin_id=?",
        (id, current_admin_id())
    )

    conn.commit()
    conn.close()

    if result.rowcount == 0:
        flash("Calendar plan not found", "error")
    else:
        flash("Calendar plan deleted", "success")

    return redirect("/calendar")


# =========================================================
# ADD STUDENT
# =========================================================

@app.route("/add", methods=["POST"])
@login_required
def add():

    roll = request.form.get("roll", "").strip()
    name = request.form.get("name", "").strip()
    password = request.form.get("password", "")

    if not roll or not name or not password:
        flash("Please fill all student fields", "error")
        return redirect("/dashboard")

    admin_id = current_admin_id()
    conn = get_db()

    if is_teacher():
        teacher = session.get("teacher")
        branch = session.get("teacher_branch")
        year = session.get("teacher_year")

        if not branch or not year:
            conn.close()
            return "Teacher branch/year is missing"

    else:
        teacher = request.form.get("teacher", "").strip()

        if not teacher:
            conn.close()
            flash("Please select a teacher", "error")
            return redirect("/dashboard")

        teacher_row = conn.execute(
            """
            SELECT username, branch, year FROM teachers
            WHERE username=? AND admin_id=?
            """,
            (teacher, admin_id)
        ).fetchone()

        if not teacher_row:
            conn.close()
            flash("Invalid teacher selected", "error")
            return redirect("/dashboard")

        branch = teacher_row["branch"]
        year = teacher_row["year"]

    # Global unique roll check
    existing_student = conn.execute(
        "SELECT 1 FROM students WHERE LOWER(TRIM(roll))=LOWER(TRIM(?))",
        (roll,)
    ).fetchone()

    if existing_student:
        conn.close()
        flash(
            "This roll number already exists. "
            "Please use a unique roll number.",
            "error"
        )
        return redirect("/dashboard")

    conn.execute(
        """
        INSERT INTO students
        (roll, name, branch, year, password, admin_id, teacher)
        VALUES (?, ?, ?, ?, ?, ?, ?)
        """,
        (roll, name, branch, year, hash_pw(password), admin_id, teacher)
    )

    conn.commit()
    conn.close()

    flash("Student added successfully!", "success")
    return redirect("/students")


# =========================================================
# ADD TEACHER
# =========================================================

@app.route("/add_teacher", methods=["POST"])
@admin_required
def add_teacher():

    username = request.form.get("username", "").strip()
    password = request.form.get("password", "")
    branch = request.form.get("branch", "").strip()
    year = request.form.get("year", "").strip()

    if not username or not password:
        flash("Please enter teacher username and password", "error")
        return redirect("/dashboard")

    if not branch or not year:
        flash("Please select teacher branch and year", "error")
        return redirect("/dashboard")

    admin_id = current_admin_id()
    conn = get_db()

    existing_teacher = conn.execute(
        "SELECT 1 FROM teachers WHERE TRIM(username)=TRIM(?) LIMIT 1",
        (username,)
    ).fetchone()

    existing_admin = conn.execute(
        "SELECT 1 FROM admins WHERE LOWER(TRIM(name))=LOWER(TRIM(?)) LIMIT 1",
        (username,)
    ).fetchone()

    if existing_teacher or existing_admin:
        conn.close()
        flash(
            "Username already exists. Please choose another username.",
            "error"
        )
        return redirect("/dashboard")

    conn.execute(
        """
        INSERT INTO teachers (username, password, branch, year, admin_id)
        VALUES (?, ?, ?, ?, ?)
        """,
        (username, hash_pw(password), branch, year, admin_id)
    )

    conn.commit()
    conn.close()

    flash("Teacher added successfully!", "success")
    return redirect("/dashboard")


# =========================================================
# STUDENTS
# =========================================================

@app.route("/students")
@login_required
def students():

    conn = get_db()
    admin_id = current_admin_id()

    if is_teacher():
        data = conn.execute(
            f"""
            SELECT * FROM students
            WHERE admin_id=? AND {scope()}
            ORDER BY roll
            """,
            (admin_id, *teacher_scope_params())
        ).fetchall()
    else:
        data = conn.execute(
            "SELECT * FROM students WHERE admin_id=? ORDER BY roll",
            (admin_id,)
        ).fetchall()

    conn.close()

    return render_template("students.html", data=data)


# =========================================================
# MARK ATTENDANCE
# =========================================================

@app.route("/mark", methods=["POST"])
@teacher_required
def mark():

    roll = request.form.get("roll", "").strip()
    today = str(date.today())
    admin_id = current_admin_id()

    conn = get_db()

    reason = holiday_block_reason(conn, today, admin_id)

    if reason:
        conn.close()
        flash("Attendance is blocked. " + reason, "error")
        return redirect("/dashboard")

    student = get_staff_student(conn, roll, admin_id)

    if not student:
        conn.close()
        flash("Student not found or access denied", "error")
        return redirect("/dashboard")

    existing = conn.execute(
        """
        SELECT 1 FROM attendance
        WHERE LOWER(TRIM(roll))=LOWER(TRIM(?)) AND date=? AND admin_id=?
        """,
        (roll, today, admin_id)
    ).fetchone()

    if existing:
        conn.close()
        flash("Attendance already marked for today", "error")
        return redirect("/dashboard")

    conn.execute(
        """
        INSERT INTO attendance (roll, name, date, status, admin_id, teacher)
        VALUES (?, ?, ?, ?, ?, ?)
        """,
        (
            student["roll"], student["name"], today,
            "Present", admin_id, session.get("teacher")
        )
    )

    conn.commit()
    conn.close()

    flash("Attendance marked successfully", "success")
    return redirect("/dashboard")


# =========================================================
# VIEW ATTENDANCE
# =========================================================

@app.route("/attendance")
@login_required
def attendance():

    selected_date = request.args.get("date")
    conn = get_db()
    admin_id = current_admin_id()

    if is_teacher():
        query = f"""
            SELECT a.* FROM attendance a
            JOIN students s ON a.roll=s.roll AND a.admin_id=s.admin_id
            WHERE a.admin_id=? AND {scope('s')}
        """
        params = [admin_id, *teacher_scope_params()]
    else:
        query = "SELECT * FROM attendance WHERE admin_id=?"
        params = [admin_id]

    if selected_date:
        query += " AND date=?"
        params.append(selected_date)

    query += " ORDER BY date DESC, roll ASC"

    data = conn.execute(query, params).fetchall()
    conn.close()

    return render_template(
        "attendance.html", data=data, selected_date=selected_date
    )


@app.route("/delete_attendance/<roll>/<att_date>")
@login_required
def delete_attendance(roll, att_date):

    conn = get_db()
    admin_id = current_admin_id()

    if not get_staff_student(conn, roll, admin_id):
        conn.close()
        return "Access Denied"

    conn.execute(
        "DELETE FROM attendance WHERE roll=? AND date=? AND admin_id=?",
        (roll, att_date, admin_id)
    )

    conn.commit()
    conn.close()

    return redirect("/attendance")


# =========================================================
# STUDENT LOGIN
# =========================================================

@app.route("/student_login", methods=["GET", "POST"])
def student_login():

    if request.method == "POST":

        roll = request.form.get("roll", "").strip()
        password = request.form.get("password", "")

        conn = get_db()

        students_found = conn.execute(
            "SELECT * FROM students WHERE LOWER(TRIM(roll))=LOWER(TRIM(?))",
            (roll,)
        ).fetchall()

        if len(students_found) > 1:
            conn.close()
            return (
                "Login error: this roll number exists more than once. "
                "Please ask the admin to make the roll number unique."
            )

        if len(students_found) == 1:
            student = students_found[0]
            valid, upgrade = check_pw(student["password"], password)

            if valid:
                if student["admin_id"] is None:
                    conn.close()
                    return "Student account is not assigned to an admin."

                if upgrade:
                    conn.execute(
                        "UPDATE students SET password=? WHERE roll=? AND admin_id=?",
                        (hash_pw(password), student["roll"], student["admin_id"])
                    )
                    conn.commit()

                session.clear()
                session["role"] = "student"
                session["student_roll"] = student["roll"]
                session["student_admin_id"] = student["admin_id"]
                session["student_name"] = student["name"]
                session["student_branch"] = student["branch"]
                session["student_year"] = student["year"]
                session["student_teacher"] = student["teacher"]

                conn.close()
                return redirect("/student_dashboard")

        conn.close()
        return "Invalid Roll Number or Password"

    return render_template("student_login.html")


# =========================================================
# STUDENT DASHBOARD
# =========================================================

@app.route("/student_dashboard")
def student_dashboard():

    if not is_student():
        return redirect("/student_login")

    roll = session.get("student_roll")
    admin_id = session.get("student_admin_id")

    conn = get_db()

    student = conn.execute(
        "SELECT * FROM students WHERE roll=? AND admin_id=?",
        (roll, admin_id)
    ).fetchone()

    if not student:
        conn.close()
        session.clear()
        return redirect("/student_login")

    attendance_rows = conn.execute(
        """
        SELECT * FROM attendance
        WHERE roll=? AND admin_id=? ORDER BY date DESC
        """,
        (roll, admin_id)
    ).fetchall()

    notices = conn.execute(
        "SELECT * FROM notices WHERE admin_id=? ORDER BY id DESC",
        (admin_id,)
    ).fetchall()

    conn.close()

    return render_template(
        "student_dashboard.html",
        student=student,
        attendance=attendance_rows,
        notices=notices
    )


# =========================================================
# LOGOUT
# =========================================================

@app.route("/student_logout")
def student_logout():
    session.clear()
    return redirect("/student_login")


@app.route("/logout")
def logout():
    session.clear()
    return redirect("/")


# =========================================================
# DELETE STUDENT
# =========================================================

@app.route("/delete_student/<roll>", methods=["POST"])
@login_required
def delete_student(roll):

    conn = get_db()
    admin_id = current_admin_id()

    student = get_staff_student(conn, roll, admin_id)

    if not student:
        conn.close()
        return "Access Denied"

    real_roll = student["roll"]

    for table in ("attendance", "attendance_requests", "messages", "students"):
        conn.execute(
            f"DELETE FROM {table} WHERE roll=? AND admin_id=?",
            (real_roll, admin_id)
        )

    conn.commit()
    conn.close()

    flash("Student deleted successfully", "success")
    return redirect("/students")


# =========================================================
# EXPORT EXCEL
# =========================================================

@app.route("/export_excel")
@login_required
def export_excel():

    selected_date = request.args.get("date")
    conn = get_db()
    admin_id = current_admin_id()

    query = """
        SELECT a.roll, a.name, s.branch, s.year,
               a.date, a.status, a.teacher
        FROM attendance a
        LEFT JOIN students s
        ON a.roll=s.roll AND a.admin_id=s.admin_id
        WHERE a.admin_id=?
    """
    params = [admin_id]

    if is_teacher():
        query += f" AND {scope('s')}"
        params += list(teacher_scope_params())

    if selected_date:
        query += " AND a.date=?"
        params.append(selected_date)

    query += " ORDER BY a.date ASC, a.roll ASC"

    data = conn.execute(query, params).fetchall()
    conn.close()

    wb = Workbook()
    ws = wb.active
    ws.title = "Attendance Report"

    dark_blue = "1F4E78"
    white = "FFFFFF"
    green = "C6EFCE"
    red = "FFC7CE"
    border_color = "B7C9E2"

    ws.merge_cells("A1:G1")
    ws["A1"] = "STUDENT ATTENDANCE REPORT"
    ws["A1"].font = Font(bold=True, size=18, color=white)
    ws["A1"].fill = PatternFill("solid", fgColor=dark_blue)
    ws["A1"].alignment = Alignment(horizontal="center")
    ws.row_dimensions[1].height = 35

    ws.merge_cells("A2:G2")
    ws["A2"] = (
        f"Attendance Date: {selected_date}"
        if selected_date else "Attendance Date: All Dates"
    )
    ws["A2"].alignment = Alignment(horizontal="center")

    headers = [
        "Roll Number", "Student Name", "Branch", "Year",
        "Date", "Status", "Teacher"
    ]

    for col, header in enumerate(headers, 1):
        cell = ws.cell(row=4, column=col, value=header)
        cell.font = Font(bold=True, color=white)
        cell.fill = PatternFill("solid", fgColor=dark_blue)
        cell.alignment = Alignment(horizontal="center")

    side = Side(style="thin", color=border_color)
    thin_border = Border(left=side, right=side, top=side, bottom=side)

    for row_num, row in enumerate(data, 5):
        values = [
            row["roll"], row["name"],
            row["branch"] or "N/A", row["year"] or "N/A",
            row["date"], row["status"], row["teacher"] or "N/A"
        ]

        for col, value in enumerate(values, 1):
            cell = ws.cell(row=row_num, column=col, value=value)
            cell.alignment = Alignment(horizontal="center")
            cell.border = thin_border

            if col == 6 and value == "Present":
                cell.fill = PatternFill("solid", fgColor=green)
                cell.font = Font(bold=True, color="006100")
            elif col == 6 and value == "Absent":
                cell.fill = PatternFill("solid", fgColor=red)
                cell.font = Font(bold=True, color="9C0006")

    if data:
        ws.auto_filter.ref = f"A4:G{4 + len(data)}"

    ws.freeze_panes = "A5"

    for column, width in {
        "A": 18, "B": 25, "C": 15, "D": 12, "E": 18, "F": 15, "G": 22
    }.items():
        ws.column_dimensions[column].width = width

    ws.page_setup.orientation = "landscape"
    ws.page_setup.fitToWidth = 1
    ws.page_setup.fitToHeight = 0
    ws.sheet_properties.pageSetUpPr.fitToPage = True
    ws.oddFooter.center.text = "Student Attendance System"

    buffer = BytesIO()
    wb.save(buffer)
    buffer.seek(0)

    return send_file(
        buffer,
        as_attachment=True,
        download_name="attendance_report.xlsx",
        mimetype=(
            "application/vnd.openxmlformats-officedocument."
            "spreadsheetml.sheet"
        )
    )


# =========================================================
# STUDENT ATTENDANCE REQUEST
# =========================================================

@app.route("/send_request", methods=["POST"])
def send_request():

    if not is_student():
        return redirect("/student_login")

    roll = session.get("student_roll")
    admin_id = session.get("student_admin_id")

    conn = get_db()

    student = conn.execute(
        "SELECT * FROM students WHERE roll=? AND admin_id=?",
        (roll, admin_id)
    ).fetchone()

    if not student:
        conn.close()
        return redirect("/student_login")

    today = str(date.today())

    existing = conn.execute(
        """
        SELECT 1 FROM attendance_requests
        WHERE roll=? AND admin_id=? AND request_date=? AND status='Pending'
        """,
        (roll, admin_id, today)
    ).fetchone()

    if existing:
        conn.close()
        flash("Request already submitted", "error")
        return redirect("/student_dashboard")

    conn.execute(
        """
        INSERT INTO attendance_requests
        (roll, name, request_date, status, admin_id)
        VALUES (?, ?, ?, ?, ?)
        """,
        (roll, student["name"], today, "Pending", admin_id)
    )

    conn.commit()
    conn.close()

    flash("Attendance request submitted", "success")
    return redirect("/student_dashboard")


# =========================================================
# REQUESTS
# =========================================================

@app.route("/requests")
@teacher_required
def requests():

    conn = get_db()

    data = conn.execute(
        f"""
        SELECT ar.* FROM attendance_requests ar
        JOIN students s ON ar.roll=s.roll AND ar.admin_id=s.admin_id
        WHERE ar.status='Pending' AND ar.admin_id=? AND {scope('s')}
        ORDER BY ar.id DESC
        """,
        (current_admin_id(), *teacher_scope_params())
    ).fetchall()

    conn.close()

    return render_template("requests.html", data=data)


def fetch_scoped_request(conn, req_id):
    return conn.execute(
        f"""
        SELECT ar.* FROM attendance_requests ar
        JOIN students s ON ar.roll=s.roll AND ar.admin_id=s.admin_id
        WHERE ar.id=? AND ar.admin_id=? AND {scope('s')}
        """,
        (req_id, current_admin_id(), *teacher_scope_params())
    ).fetchone()


@app.route("/approve/<int:id>")
@teacher_required
def approve(id):

    conn = get_db()
    admin_id = current_admin_id()

    req = fetch_scoped_request(conn, id)

    if not req:
        conn.close()
        return "Access Denied"

    if req["status"] != "Pending":
        conn.close()
        flash("This request has already been processed", "error")
        return redirect("/requests")

    student = conn.execute(
        "SELECT * FROM students WHERE roll=? AND admin_id=?",
        (req["roll"], admin_id)
    ).fetchone()

    if not student:
        conn.close()
        return "Access Denied"

    existing = conn.execute(
        "SELECT 1 FROM attendance WHERE roll=? AND date=? AND admin_id=?",
        (req["roll"], req["request_date"], admin_id)
    ).fetchone()

    if not existing:
        conn.execute(
            """
            INSERT INTO attendance
            (roll, name, date, status, admin_id, teacher)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (
                req["roll"], student["name"], req["request_date"],
                "Present", admin_id, session.get("teacher")
            )
        )

    conn.execute(
        "UPDATE attendance_requests SET status='Approved' WHERE id=? AND admin_id=?",
        (id, admin_id)
    )

    conn.commit()
    conn.close()

    flash("Attendance request approved", "success")
    return redirect("/requests")


@app.route("/reject/<int:id>")
@teacher_required
def reject(id):

    conn = get_db()
    admin_id = current_admin_id()

    if not fetch_scoped_request(conn, id):
        conn.close()
        return "Access Denied"

    conn.execute(
        "UPDATE attendance_requests SET status='Rejected' WHERE id=? AND admin_id=?",
        (id, admin_id)
    )

    conn.commit()
    conn.close()

    flash("Attendance request rejected", "success")
    return redirect("/requests")


# =========================================================
# MESSAGES
# =========================================================

@app.route("/send_message", methods=["POST"])
def send_message():

    if not is_student():
        return redirect("/student_login")

    roll = session.get("student_roll")
    admin_id = session.get("student_admin_id")
    message = request.form.get("message", "").strip()

    if not message:
        flash("Message cannot be empty", "error")
        return redirect("/student_dashboard")

    conn = get_db()

    student = conn.execute(
        "SELECT 1 FROM students WHERE roll=? AND admin_id=?",
        (roll, admin_id)
    ).fetchone()

    if not student:
        conn.close()
        return redirect("/student_login")

    conn.execute(
        """
        INSERT INTO messages (roll, message, msg_date, admin_id)
        VALUES (?, ?, ?, ?)
        """,
        (roll, message, str(date.today()), admin_id)
    )

    conn.commit()
    conn.close()

    flash("Message sent successfully", "success")
    return redirect("/student_dashboard")


@app.route("/messages")
@login_required
def messages():

    conn = get_db()
    admin_id = current_admin_id()

    query = """
        SELECT m.* FROM messages m
        JOIN students s ON m.roll=s.roll AND m.admin_id=s.admin_id
        WHERE m.admin_id=?
    """
    params = [admin_id]

    if is_teacher():
        query += f" AND {scope('s')}"
        params += list(teacher_scope_params())

    query += " ORDER BY m.id DESC"

    data = conn.execute(query, params).fetchall()
    conn.close()

    return render_template("messages.html", data=data)


# =========================================================
# AUTO ABSENT
# =========================================================

@app.route("/auto_absent")
@teacher_required
def auto_absent():

    today = str(date.today())
    admin_id = current_admin_id()

    conn = get_db()

    reason = holiday_block_reason(conn, today, admin_id)

    if reason:
        conn.close()
        flash("Auto absent is blocked. " + reason, "error")
        return redirect("/attendance")

    students_data = conn.execute(
        f"SELECT * FROM students WHERE admin_id=? AND {scope()}",
        (admin_id, *teacher_scope_params())
    ).fetchall()

    for student in students_data:
        existing = conn.execute(
            "SELECT 1 FROM attendance WHERE roll=? AND date=? AND admin_id=?",
            (student["roll"], today, admin_id)
        ).fetchone()

        if not existing:
            conn.execute(
                """
                INSERT INTO attendance
                (roll, name, date, status, admin_id, teacher)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    student["roll"], student["name"], today,
                    "Absent", admin_id, session.get("teacher")
                )
            )

    conn.commit()
    conn.close()

    flash("Auto absent completed successfully", "success")
    return redirect("/attendance")


# =========================================================
# NOTICE BOARD
# =========================================================

@app.route("/notice_board")
@login_required
def notice_board():

    conn = get_db()

    data = conn.execute(
        "SELECT * FROM notices WHERE admin_id=? ORDER BY id DESC",
        (current_admin_id(),)
    ).fetchall()

    conn.close()

    return render_template("notice_board.html", data=data)


@app.route("/add_notice", methods=["POST"])
@admin_required
def add_notice():

    title = request.form.get("title", "").strip()
    message = request.form.get("message", "").strip()

    if not title or not message:
        flash("Title and message are required", "error")
        return redirect("/notice_board")

    poster = request.files.get("poster")
    filename = ""

    if poster and poster.filename:
        safe_name = secure_filename(poster.filename)
        ext = safe_name.rsplit(".", 1)[-1].lower() if "." in safe_name else ""

        if ext not in ALLOWED_IMAGES:
            flash("Poster must be an image (png, jpg, jpeg, gif, webp)", "error")
            return redirect("/notice_board")

        filename = f"{uuid.uuid4().hex[:8]}_{safe_name}"

        upload_folder = os.path.join(app.root_path, "uploads", "notices")
        os.makedirs(upload_folder, exist_ok=True)
        poster.save(os.path.join(upload_folder, filename))

    conn = get_db()

    conn.execute(
        """
        INSERT INTO notices (title, message, poster, notice_date, admin_id)
        VALUES (?, ?, ?, ?, ?)
        """,
        (title, message, filename, str(date.today()), current_admin_id())
    )

    conn.commit()
    conn.close()

    flash("Notice added successfully", "success")
    return redirect("/notice_board")


@app.route("/uploads/notices/<filename>")
def notice_image(filename):

    return send_from_directory(
        os.path.join(app.root_path, "uploads", "notices"),
        filename
    )


@app.route("/delete_notice/<int:id>", methods=["POST"])
@admin_required
def delete_notice(id):

    conn = get_db()
    admin_id = current_admin_id()

    notice = conn.execute(
        "SELECT * FROM notices WHERE id=? AND admin_id=?",
        (id, admin_id)
    ).fetchone()

    if not notice:
        conn.close()
        return "Access Denied"

    if notice["poster"]:
        image_path = os.path.join(
            app.root_path, "uploads", "notices", notice["poster"]
        )
        if os.path.exists(image_path):
            try:
                os.remove(image_path)
            except OSError:
                pass

    conn.execute(
        "DELETE FROM notices WHERE id=? AND admin_id=?", (id, admin_id)
    )

    conn.commit()
    conn.close()

    flash("Notice deleted successfully", "success")
    return redirect("/notice_board")


# =========================================================
# CHANGE STUDENT PASSWORD
# =========================================================

@app.route("/change_password", methods=["POST"])
def change_password():

    if not is_student():
        return redirect("/student_login")

    roll = session.get("student_roll")
    admin_id = session.get("student_admin_id")

    current_password = request.form.get("current_password", "")
    new_password = request.form.get("new_password", "")

    if not new_password:
        flash("New password cannot be empty", "error")
        return redirect("/student_dashboard")

    conn = get_db()

    student = conn.execute(
        "SELECT * FROM students WHERE roll=? AND admin_id=?",
        (roll, admin_id)
    ).fetchone()

    valid = False
    if student:
        valid, _ = check_pw(student["password"], current_password)

    if not valid:
        conn.close()
        flash("Current password is incorrect", "error")
        return redirect("/student_dashboard")

    conn.execute(
        "UPDATE students SET password=? WHERE roll=? AND admin_id=?",
        (hash_pw(new_password), roll, admin_id)
    )

    conn.commit()
    conn.close()

    flash("Password changed successfully", "success")
    return redirect("/student_dashboard")


# =========================================================
# TEACHERS
# =========================================================

@app.route("/teachers")
@admin_required
def teachers():

    conn = get_db()

    data = conn.execute(
        "SELECT * FROM teachers WHERE admin_id=? ORDER BY username",
        (current_admin_id(),)
    ).fetchall()

    conn.close()

    return render_template("teachers.html", data=data)


@app.route("/delete_teacher/<username>", methods=["POST"])
@admin_required
def delete_teacher(username):

    conn = get_db()

    result = conn.execute(
        "DELETE FROM teachers WHERE username=? AND admin_id=?",
        (username, current_admin_id())
    )

    conn.commit()
    conn.close()

    if result.rowcount == 0:
        flash("Teacher not found", "error")
    else:
        flash("Teacher deleted successfully", "success")

    return redirect("/teachers")


# =========================================================
# ADMIN REGISTRATION
# =========================================================

@app.route("/register_admin", methods=["GET", "POST"])
def register_admin():

    if request.method == "POST":

        name = request.form.get("name", "").strip()
        email = request.form.get("email", "").strip()
        phone = request.form.get("phone", "").strip()
        password = request.form.get("password", "")

        if not name or not email or not phone or not password:
            return "All fields are required"

        conn = get_db()

        existing_admin = conn.execute(
            "SELECT 1 FROM admins WHERE LOWER(TRIM(name))=LOWER(TRIM(?))",
            (name,)
        ).fetchone()

        if existing_admin:
            conn.close()
            return (
                "Admin name already exists. "
                "Please choose a unique admin name."
            )

        existing_teacher = conn.execute(
            "SELECT 1 FROM teachers WHERE TRIM(username)=TRIM(?) LIMIT 1",
            (name,)
        ).fetchone()

        if existing_teacher:
            conn.close()
            return (
                "This name is already used by a teacher username. "
                "Please choose another admin name."
            )

        try:
            conn.execute(
                """
                INSERT INTO admins (name, email, phone, password)
                VALUES (?, ?, ?, ?)
                """,
                (name, email, phone, hash_pw(password))
            )
            conn.commit()

        except sqlite3.IntegrityError:
            conn.close()
            return "Email or phone already registered"

        conn.close()
        return redirect("/")

    return render_template("register_admin.html")


# =========================================================
# ADMIN DEBUG / CHECK ROUTES (admin only)
# =========================================================

@app.route("/check_students")
@admin_required
def check_students():

    conn = get_db()
    data = conn.execute(
        "SELECT roll, name, branch, year, admin_id, teacher "
        "FROM students WHERE admin_id=?",
        (current_admin_id(),)
    ).fetchall()
    conn.close()

    return str([dict(r) for r in data])


@app.route("/check_teachers")
@admin_required
def check_teachers():

    conn = get_db()
    data = conn.execute(
        "SELECT username, branch, year, admin_id "
        "FROM teachers WHERE admin_id=?",
        (current_admin_id(),)
    ).fetchall()
    conn.close()

    return str([dict(r) for r in data])


@app.route("/check_admins")
@admin_required
def check_admins():

    conn = get_db()
    data = conn.execute(
        "SELECT id, name, email, phone FROM admins WHERE id=?",
        (current_admin_id(),)
    ).fetchall()
    conn.close()

    return str([dict(r) for r in data])


@app.route("/check_attendance_table")
@admin_required
def check_attendance_table():

    conn = get_db()
    data = conn.execute("PRAGMA table_info(attendance)").fetchall()
    conn.close()

    return str([dict(r) for r in data])


@app.route("/check_teacher_table")
@admin_required
def check_teacher_table():

    conn = get_db()
    data = conn.execute("PRAGMA table_info(teachers)").fetchall()
    conn.close()

    return str([dict(r) for r in data])


@app.route("/check_students_table")
@admin_required
def check_students_table():

    conn = get_db()
    data = conn.execute("PRAGMA table_info(students)").fetchall()
    conn.close()

    return str([dict(r) for r in data])


@app.route("/update_db")
@admin_required
def update_db():

    init_db()
    return "Database migration completed successfully."


@app.route("/check_database")
@admin_required
def check_database():

    conn = get_db()

    tables = conn.execute(
        "SELECT name FROM sqlite_master WHERE type='table' ORDER BY name"
    ).fetchall()

    result = []

    for table in tables:
        name = table["name"]
        columns = conn.execute(f"PRAGMA table_info({name})").fetchall()
        result.append({
            "table": name,
            "columns": [dict(c) for c in columns]
        })

    conn.close()

    return str(result)


@app.route("/find_duplicate_teachers")
@admin_required
def find_duplicate_teachers():

    conn = get_db()

    duplicates = conn.execute(
        """
        SELECT username, COUNT(*) AS total
        FROM teachers
        GROUP BY LOWER(TRIM(username))
        HAVING COUNT(*) > 1
        """
    ).fetchall()

    conn.close()

    if not duplicates:
        return "No duplicate teacher usernames found."

    result = "<h2>Duplicate Teacher Usernames</h2>"

    for row in duplicates:
        result += (
            f"<p><b>{escape(row['username'])}</b> "
            f"- {row['total']} accounts</p>"
        )

    return result


@app.route("/check_all_teachers")
@admin_required
def check_all_teachers():

    conn = get_db()

    data = conn.execute(
        """
        SELECT username, branch, year, admin_id
        FROM teachers ORDER BY admin_id, username
        """
    ).fetchall()

    conn.close()

    return str([dict(r) for r in data])


# =========================================================
# RUN
# =========================================================

if __name__ == "__main__":
    app.run(debug=os.environ.get("FLASK_DEBUG") == "1")