# 🛡️ Secure Login Demo System

> **Hackathon Project — Chakki Cyber**  
> A comprehensive authentication system demonstrating modern cybersecurity practices.

---

## 🚀 Features

| Feature | Description |
|---------|-------------|
| **Password Hashing** | PBKDF2-SHA256 encryption (never stores plain passwords) |
| **OTP Verification** | 6-digit one-time password with 2-minute expiry |
| **CAPTCHA Protection** | Math-based CAPTCHA activates after 3 failed attempts |
| **Brute Force Prevention** | Account lockout after 5 failed attempts (5 min) |
| **Role-Based Access** | Admin & User roles with separate dashboards |
| **Audit Logging** | Complete login history with IP tracking |
| **Password Strength Meter** | Real-time strength checking with visual feedback |
| **Session Management** | Secure sessions with 30-minute timeout |

---

## 🛠️ Tech Stack

- **Backend:** Python + Flask
- **Database:** SQLite
- **Frontend:** HTML5 + CSS3 + JavaScript + Bootstrap 5
- **Security:** Werkzeug (PBKDF2-SHA256), Custom OTP, Math CAPTCHA

---

## 📦 Setup & Run

```bash
# 1. Install dependencies
pip install -r requirements.txt

# 2. Run the application
python app.py

# 3. Open in browser
# http://127.0.0.1:5000
```

---

## 🔑 Default Admin Login

| Field | Value |
|-------|-------|
| Username | `admin` |
| Password | `Admin@123` |

---

## 📁 Project Structure

```
secure-login-system/
├── app.py                  # Main Flask application
├── requirements.txt        # Python dependencies
├── database.db            # SQLite database (auto-created)
├── README.md              # This file
└── templates/
    ├── base.html          # Base template with navbar & styling
    ├── index.html         # Landing page
    ├── login.html         # Login page with CAPTCHA
    ├── register.html      # Registration with password strength
    ├── verify_otp.html    # OTP verification page
    ├── dashboard.html     # User dashboard
    └── admin.html         # Admin panel
```

---

## 🔒 Security Architecture

### Authentication Flow
```
Register → Password Hashed (PBKDF2-SHA256) → Stored in DB
    ↓
Login → Verify Hash → OTP Generated → OTP Verified → Session Created
    ↓
Failed? → Count Attempts → CAPTCHA at 3 → Lock at 5 → Cooldown 5min
```

### Why This Matters (Presentation Points)

1. **Authentication vs Authorization**
   - Authentication = "Who are you?" (login)
   - Authorization = "What can you do?" (role-based access)

2. **Why Password Hashing?**
   - Plain text passwords = disaster if DB is breached
   - PBKDF2 = slow hash = hard to brute force
   - Each password gets unique salt

3. **Brute Force Prevention**
   - Rate limiting (attempt counter)
   - CAPTCHA (blocks automated attacks)
   - Account lockout (time-based cooldown)

4. **Two-Factor Authentication (2FA)**
   - Something you know (password)
   - Something you have (OTP code)

---

## 🎯 Demo Scenarios for Judges

1. **Normal Login Flow** — Register → Login → OTP → Dashboard
2. **Wrong Password** — Show attempt counter decreasing
3. **CAPTCHA Trigger** — Fail 3 times, CAPTCHA appears
4. **Account Lockout** — Fail 5 times, account locked for 5 min
5. **Admin Panel** — Show user management & audit logs
6. **Password Strength** — Show real-time meter on registration

---

*Built with ❤️ for Cybersecurity Hackathon*
