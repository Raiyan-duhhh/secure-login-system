"""
🛡️ Secure Login Demo System - Basic Authentication
Hackathon Project: Cybersecurity Focus
Built with Flask + SQLite + Password Hashing + OTP + CAPTCHA + Rate Limiting
"""

import os
import random
import string
import sqlite3
import hashlib
import secrets
import time
from datetime import datetime, timedelta
from functools import wraps

from flask import (
    Flask, render_template, request, redirect, url_for,
    session, flash, jsonify, g
)
from werkzeug.security import generate_password_hash, check_password_hash

app = Flask(__name__)
app.secret_key = secrets.token_hex(32)
app.permanent_session_lifetime = timedelta(minutes=30)

DATABASE = os.path.join(os.path.dirname(__file__), 'database.db')

# ─── Configuration ───────────────────────────────────────────────
MAX_LOGIN_ATTEMPTS = 5
LOCKOUT_DURATION = 300  # 5 minutes in seconds
OTP_EXPIRY = 120        # 2 minutes
CAPTCHA_THRESHOLD = 3   # Show CAPTCHA after 3 failed attempts


# ─── Database Helper ─────────────────────────────────────────────
def get_db():
    if 'db' not in g:
        g.db = sqlite3.connect(DATABASE)
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(exception):
    db = g.pop('db', None)
    if db is not None:
        db.close()


def init_db():
    """Initialize the database with tables."""
    db = sqlite3.connect(DATABASE)
    db.executescript('''
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            email TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            role TEXT DEFAULT 'user',
            is_active INTEGER DEFAULT 1,
            failed_attempts INTEGER DEFAULT 0,
            locked_until TEXT DEFAULT NULL,
            created_at TEXT DEFAULT CURRENT_TIMESTAMP,
            last_login TEXT DEFAULT NULL
        );

        CREATE TABLE IF NOT EXISTS login_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER,
            username TEXT,
            ip_address TEXT,
            status TEXT,
            message TEXT,
            timestamp TEXT DEFAULT CURRENT_TIMESTAMP
        );

        CREATE TABLE IF NOT EXISTS otp_codes (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            code TEXT NOT NULL,
            expires_at TEXT NOT NULL,
            used INTEGER DEFAULT 0
        );

        CREATE TABLE IF NOT EXISTS sessions_log (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER,
            session_token TEXT,
            ip_address TEXT,
            login_time TEXT DEFAULT CURRENT_TIMESTAMP,
            logout_time TEXT DEFAULT NULL
        );
    ''')

    # Create default admin if not exists
    cursor = db.execute("SELECT * FROM users WHERE username = 'admin'")
    if cursor.fetchone() is None:
        admin_hash = generate_password_hash('Admin@123', method='pbkdf2:sha256')
        db.execute(
            "INSERT INTO users (username, email, password_hash, role) VALUES (?, ?, ?, ?)",
            ('admin', 'admin@securlogin.com', admin_hash, 'admin')
        )
        print("✅ Default admin created — admin / Admin@123")

    db.commit()
    db.close()


# ─── CAPTCHA Generator ──────────────────────────────────────────
def generate_captcha():
    """Generate a simple math CAPTCHA."""
    a = random.randint(1, 20)
    b = random.randint(1, 20)
    ops = [('+', a + b), ('-', abs(a - b)), ('×', a * b)]
    op, answer = random.choice(ops)
    if op == '-' and a < b:
        a, b = b, a
        answer = a - b
    question = f"{a} {op} {b} = ?"
    session['captcha_answer'] = str(answer)
    return question


# ─── OTP Generator ──────────────────────────────────────────────
def generate_otp(user_id):
    """Generate a 6-digit OTP for a user."""
    code = ''.join(random.choices(string.digits, k=6))
    expires_at = (datetime.now() + timedelta(seconds=OTP_EXPIRY)).isoformat()
    db = get_db()
    db.execute(
        "INSERT INTO otp_codes (user_id, code, expires_at) VALUES (?, ?, ?)",
        (user_id, code, expires_at)
    )
    db.commit()
    return code


def verify_otp(user_id, code):
    """Verify OTP code for a user."""
    db = get_db()
    otp = db.execute(
        """SELECT * FROM otp_codes 
           WHERE user_id = ? AND code = ? AND used = 0 
           ORDER BY id DESC LIMIT 1""",
        (user_id, code)
    ).fetchone()
    if otp and datetime.fromisoformat(otp['expires_at']) > datetime.now():
        db.execute("UPDATE otp_codes SET used = 1 WHERE id = ?", (otp['id'],))
        db.commit()
        return True
    return False


# ─── Logging ─────────────────────────────────────────────────────
def log_login_attempt(user_id, username, status, message):
    """Log every login attempt for audit trail."""
    db = get_db()
    db.execute(
        "INSERT INTO login_logs (user_id, username, ip_address, status, message) VALUES (?, ?, ?, ?, ?)",
        (user_id, username, request.remote_addr, status, message)
    )
    db.commit()


# ─── Decorators ──────────────────────────────────────────────────
def login_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if 'user_id' not in session:
            flash('Please login first.', 'warning')
            return redirect(url_for('login'))
        return f(*args, **kwargs)
    return decorated


def admin_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if 'user_id' not in session:
            flash('Please login first.', 'warning')
            return redirect(url_for('login'))
        if session.get('role') != 'admin':
            flash('Admin access required.', 'danger')
            return redirect(url_for('dashboard'))
        return f(*args, **kwargs)
    return decorated


# ─── Password Strength Checker ───────────────────────────────────
def check_password_strength(password):
    """Check password strength and return (is_valid, message)."""
    if len(password) < 8:
        return False, "Password must be at least 8 characters"
    if not any(c.isupper() for c in password):
        return False, "Password must contain at least one uppercase letter"
    if not any(c.islower() for c in password):
        return False, "Password must contain at least one lowercase letter"
    if not any(c.isdigit() for c in password):
        return False, "Password must contain at least one digit"
    if not any(c in '!@#$%^&*()_+-=[]{}|;:,.<>?' for c in password):
        return False, "Password must contain at least one special character"
    return True, "Strong password"


# ═══════════════════════════════════════════════════════════════════
#  ROUTES
# ═══════════════════════════════════════════════════════════════════

@app.route('/')
def index():
    if 'user_id' in session:
        return redirect(url_for('dashboard'))
    return render_template('index.html')


@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        email = request.form.get('email', '').strip()
        password = request.form.get('password', '')
        confirm = request.form.get('confirm_password', '')

        # Validation
        if not all([username, email, password, confirm]):
            flash('All fields are required.', 'danger')
            return render_template('register.html')

        if password != confirm:
            flash('Passwords do not match.', 'danger')
            return render_template('register.html')

        is_strong, msg = check_password_strength(password)
        if not is_strong:
            flash(msg, 'danger')
            return render_template('register.html')

        if len(username) < 3:
            flash('Username must be at least 3 characters.', 'danger')
            return render_template('register.html')

        db = get_db()
        # Check existing user
        existing = db.execute(
            "SELECT * FROM users WHERE username = ? OR email = ?",
            (username, email)
        ).fetchone()
        if existing:
            flash('Username or email already exists.', 'danger')
            return render_template('register.html')

        # Create user with hashed password
        password_hash = generate_password_hash(password, method='pbkdf2:sha256')
        db.execute(
            "INSERT INTO users (username, email, password_hash) VALUES (?, ?, ?)",
            (username, email, password_hash)
        )
        db.commit()

        flash('Registration successful! Please login.', 'success')
        return redirect(url_for('login'))

    return render_template('register.html')


@app.route('/login', methods=['GET', 'POST'])
def login():
    # Generate captcha for display
    captcha_question = None
    failed = session.get('failed_count', 0)
    if failed >= CAPTCHA_THRESHOLD:
        captcha_question = generate_captcha()

    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        password = request.form.get('password', '')
        captcha_input = request.form.get('captcha', '').strip()

        db = get_db()
        user = db.execute(
            "SELECT * FROM users WHERE username = ?", (username,)
        ).fetchone()

        # CAPTCHA check
        if failed >= CAPTCHA_THRESHOLD:
            if captcha_input != session.get('captcha_answer'):
                flash('Incorrect CAPTCHA. Try again.', 'danger')
                log_login_attempt(None, username, 'FAILED', 'Wrong CAPTCHA')
                captcha_question = generate_captcha()
                return render_template('login.html', captcha=captcha_question, show_captcha=True)

        if user is None:
            session['failed_count'] = failed + 1
            flash('Invalid username or password.', 'danger')
            log_login_attempt(None, username, 'FAILED', 'User not found')
            if session['failed_count'] >= CAPTCHA_THRESHOLD:
                captcha_question = generate_captcha()
            return render_template('login.html', captcha=captcha_question,
                                   show_captcha=session['failed_count'] >= CAPTCHA_THRESHOLD)

        # Check if account is locked
        if user['locked_until']:
            lock_time = datetime.fromisoformat(user['locked_until'])
            if datetime.now() < lock_time:
                remaining = int((lock_time - datetime.now()).total_seconds())
                flash(f'Account locked. Try again in {remaining} seconds.', 'danger')
                log_login_attempt(user['id'], username, 'BLOCKED', 'Account locked')
                return render_template('login.html', captcha=captcha_question,
                                       show_captcha=failed >= CAPTCHA_THRESHOLD)
            else:
                # Unlock account
                db.execute(
                    "UPDATE users SET failed_attempts = 0, locked_until = NULL WHERE id = ?",
                    (user['id'],)
                )
                db.commit()

        # Check if account is deactivated
        if not user['is_active']:
            flash('Account has been deactivated. Contact admin.', 'danger')
            log_login_attempt(user['id'], username, 'BLOCKED', 'Account deactivated')
            return render_template('login.html', captcha=captcha_question,
                                   show_captcha=failed >= CAPTCHA_THRESHOLD)

        # Verify password
        if not check_password_hash(user['password_hash'], password):
            new_attempts = user['failed_attempts'] + 1
            session['failed_count'] = failed + 1

            if new_attempts >= MAX_LOGIN_ATTEMPTS:
                locked_until = (datetime.now() + timedelta(seconds=LOCKOUT_DURATION)).isoformat()
                db.execute(
                    "UPDATE users SET failed_attempts = ?, locked_until = ? WHERE id = ?",
                    (new_attempts, locked_until, user['id'])
                )
                db.commit()
                flash(f'Account locked for {LOCKOUT_DURATION // 60} minutes after {MAX_LOGIN_ATTEMPTS} failed attempts.', 'danger')
                log_login_attempt(user['id'], username, 'LOCKED', f'Account locked after {new_attempts} attempts')
            else:
                db.execute(
                    "UPDATE users SET failed_attempts = ? WHERE id = ?",
                    (new_attempts, user['id'])
                )
                db.commit()
                remaining = MAX_LOGIN_ATTEMPTS - new_attempts
                flash(f'Invalid password. {remaining} attempts remaining.', 'danger')
                log_login_attempt(user['id'], username, 'FAILED', f'Wrong password (attempt {new_attempts})')

            if session['failed_count'] >= CAPTCHA_THRESHOLD:
                captcha_question = generate_captcha()
            return render_template('login.html', captcha=captcha_question,
                                   show_captcha=session.get('failed_count', 0) >= CAPTCHA_THRESHOLD)

        # ✅ Successful login — generate OTP
        otp_code = generate_otp(user['id'])
        session['pending_user_id'] = user['id']
        session['otp_generated'] = True

        # In a real app, send OTP via email/SMS. For demo, show it.
        flash(f'🔑 Your OTP is: {otp_code} (valid for {OTP_EXPIRY}s)', 'info')
        log_login_attempt(user['id'], username, 'OTP_SENT', 'OTP generated')
        return redirect(url_for('verify_otp_page'))

    return render_template('login.html', captcha=captcha_question,
                           show_captcha=failed >= CAPTCHA_THRESHOLD)


@app.route('/verify-otp', methods=['GET', 'POST'])
def verify_otp_page():
    if 'pending_user_id' not in session:
        return redirect(url_for('login'))

    if request.method == 'POST':
        otp_input = request.form.get('otp', '').strip()
        user_id = session['pending_user_id']

        if verify_otp(user_id, otp_input):
            db = get_db()
            user = db.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()

            # Complete login
            session.clear()
            session.permanent = True
            session['user_id'] = user['id']
            session['username'] = user['username']
            session['role'] = user['role']
            session['login_time'] = datetime.now().isoformat()

            # Reset failed attempts & update last login
            db.execute(
                "UPDATE users SET failed_attempts = 0, locked_until = NULL, last_login = ? WHERE id = ?",
                (datetime.now().isoformat(), user['id'])
            )
            # Log session
            db.execute(
                "INSERT INTO sessions_log (user_id, session_token, ip_address) VALUES (?, ?, ?)",
                (user['id'], secrets.token_hex(16), request.remote_addr)
            )
            db.commit()

            log_login_attempt(user['id'], user['username'], 'SUCCESS', 'Login successful')
            flash(f'Welcome back, {user["username"]}!', 'success')
            return redirect(url_for('dashboard'))
        else:
            flash('Invalid or expired OTP. Please try again.', 'danger')
            return render_template('verify_otp.html')

    return render_template('verify_otp.html')


@app.route('/dashboard')
@login_required
def dashboard():
    db = get_db()
    user = db.execute("SELECT * FROM users WHERE id = ?", (session['user_id'],)).fetchone()

    # Get recent login logs for this user
    logs = db.execute(
        "SELECT * FROM login_logs WHERE user_id = ? ORDER BY timestamp DESC LIMIT 10",
        (session['user_id'],)
    ).fetchall()

    return render_template('dashboard.html', user=user, logs=logs)


@app.route('/admin')
@admin_required
def admin_panel():
    db = get_db()
    users = db.execute("SELECT * FROM users ORDER BY created_at DESC").fetchall()
    logs = db.execute("SELECT * FROM login_logs ORDER BY timestamp DESC LIMIT 50").fetchall()
    sessions = db.execute("SELECT * FROM sessions_log ORDER BY login_time DESC LIMIT 20").fetchall()

    stats = {
        'total_users': db.execute("SELECT COUNT(*) FROM users").fetchone()[0],
        'active_users': db.execute("SELECT COUNT(*) FROM users WHERE is_active = 1").fetchone()[0],
        'locked_users': db.execute("SELECT COUNT(*) FROM users WHERE locked_until IS NOT NULL").fetchone()[0],
        'total_logins': db.execute("SELECT COUNT(*) FROM login_logs WHERE status = 'SUCCESS'").fetchone()[0],
        'failed_logins': db.execute("SELECT COUNT(*) FROM login_logs WHERE status = 'FAILED'").fetchone()[0],
        'recent_attacks': db.execute(
            "SELECT COUNT(*) FROM login_logs WHERE status IN ('FAILED', 'LOCKED') AND timestamp > ?",
            ((datetime.now() - timedelta(hours=1)).isoformat(),)
        ).fetchone()[0],
    }

    return render_template('admin.html', users=users, logs=logs, sessions=sessions, stats=stats)


@app.route('/admin/toggle-user/<int:user_id>')
@admin_required
def toggle_user(user_id):
    db = get_db()
    user = db.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
    if user and user['username'] != 'admin':
        new_status = 0 if user['is_active'] else 1
        db.execute("UPDATE users SET is_active = ? WHERE id = ?", (new_status, user_id))
        db.commit()
        action = 'activated' if new_status else 'deactivated'
        flash(f'User {user["username"]} has been {action}.', 'info')
    return redirect(url_for('admin_panel'))


@app.route('/admin/unlock-user/<int:user_id>')
@admin_required
def unlock_user(user_id):
    db = get_db()
    db.execute(
        "UPDATE users SET failed_attempts = 0, locked_until = NULL WHERE id = ?",
        (user_id,)
    )
    db.commit()
    flash('User unlocked successfully.', 'success')
    return redirect(url_for('admin_panel'))


@app.route('/admin/delete-user/<int:user_id>')
@admin_required
def delete_user(user_id):
    db = get_db()
    user = db.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
    if user and user['username'] != 'admin':
        db.execute("DELETE FROM users WHERE id = ?", (user_id,))
        db.commit()
        flash(f'User {user["username"]} deleted.', 'warning')
    return redirect(url_for('admin_panel'))


@app.route('/logout')
@login_required
def logout():
    username = session.get('username', 'Unknown')
    session.clear()
    flash(f'Goodbye, {username}! Logged out successfully.', 'info')
    return redirect(url_for('login'))


@app.route('/password-strength', methods=['POST'])
def password_strength_api():
    """API endpoint for real-time password strength checking."""
    password = request.json.get('password', '')
    score = 0
    feedback = []

    if len(password) >= 8:
        score += 1
    else:
        feedback.append("At least 8 characters")

    if any(c.isupper() for c in password):
        score += 1
    else:
        feedback.append("One uppercase letter")

    if any(c.islower() for c in password):
        score += 1
    else:
        feedback.append("One lowercase letter")

    if any(c.isdigit() for c in password):
        score += 1
    else:
        feedback.append("One digit")

    if any(c in '!@#$%^&*()_+-=[]{}|;:,.<>?' for c in password):
        score += 1
    else:
        feedback.append("One special character")

    if len(password) >= 12:
        score += 1

    levels = {0: 'Very Weak', 1: 'Weak', 2: 'Fair', 3: 'Medium', 4: 'Strong', 5: 'Very Strong', 6: 'Excellent'}
    colors = {0: '#dc3545', 1: '#dc3545', 2: '#fd7e14', 3: '#ffc107', 4: '#20c997', 5: '#198754', 6: '#0d6efd'}

    return jsonify({
        'score': score,
        'level': levels.get(score, 'Very Weak'),
        'color': colors.get(score, '#dc3545'),
        'feedback': feedback,
        'percentage': int((score / 6) * 100)
    })


# ═══════════════════════════════════════════════════════════════════
#  MAIN
# ═══════════════════════════════════════════════════════════════════

if __name__ == '__main__':
    init_db()
    print("\n🛡️  Secure Login Demo System")
    print("=" * 40)
    print("🌐 Running at: http://127.0.0.1:5000")
    print("👤 Admin: admin / Admin@123")
    print("=" * 40 + "\n")
    app.run(debug=True, port=5000)
