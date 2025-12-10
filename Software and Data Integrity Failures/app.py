from flask import Flask, request, session, redirect, render_template_string
import sqlite3
import os
import json

app = Flask(__name__)
app.secret_key = "dev-secret-key"

DB_PATH = "premium.db"
FLAG = os.getenv("FLAG", "FLAG{example_flag_change_me}")

LOGIN_PAGE = """
<!doctype html>
<title>Premium Panel - Login</title>
<h2>Login</h2>
<form method="POST">
  <input name="username" placeholder="username">
  <button type="submit">Login</button>
</form>
<p style="color:red;">{{ error }}</p>
"""

HOME_PAGE = """
<!doctype html>
<title>Premium Panel - Home</title>
<h1>Welcome, {{ username }}</h1>
<p>Your current role: <strong>{{ role }}</strong></p>
<p>Only users with role <code>admin</code> can access the admin page.</p>
<p>Try visiting the <a href="/admin">admin panel</a>.</p>
"""

ADMIN_PAGE = """
<!doctype html>
<title>Premium Panel - Admin</title>
<h1>Admin Panel</h1>
<p>Welcome, {{ username }} (role: {{ role }})</p>
<p>Flag: {{ flag }}</p>
"""

def init_db():
    if os.path.exists(DB_PATH):
        os.remove(DB_PATH)

    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute("CREATE TABLE users (username TEXT PRIMARY KEY, role TEXT)")
    # Normal user
    c.execute("INSERT INTO users (username, role) VALUES (?, ?)", ("alice", "user"))
    # Admin system account (cannot log in directly through the UI)
    c.execute("INSERT INTO users (username, role) VALUES (?, ?)", ("admin", "admin"))
    conn.commit()
    conn.close()

def get_user_role(username):
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute("SELECT role FROM users WHERE username = ?", (username,))
    row = c.fetchone()
    conn.close()
    if row:
        return row[0]
    return None

def set_user_role(username, new_role):
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute("UPDATE users SET role = ? WHERE username = ?", (new_role, username))
    conn.commit()
    conn.close()

@app.route("/", methods=["GET", "POST"])
def login():
    error = ""
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        if not username:
            error = "Username is required."
        elif username.lower() == "admin":
            # Admin account is not allowed to log in through this form.
            error = "Admin login disabled."
        else:
            role = get_user_role(username)
            if role is None:
                error = "Unknown user."
            else:
                session["user"] = username
                return redirect("/home")
    return render_template_string(LOGIN_PAGE, error=error)

@app.route("/home")
def home():
    username = session.get("user")
    if not username:
        return redirect("/")
    role = get_user_role(username)
    if role is None:
        return redirect("/")
    return render_template_string(HOME_PAGE, username=username, role=role)

@app.route("/admin")
def admin():
    username = session.get("user")
    if not username:
        return redirect("/")

    role = get_user_role(username)
    if role != "admin":
        return "Access denied. Admins only.", 403

    return render_template_string(ADMIN_PAGE, username=username, role=role, flag=FLAG)

@app.route("/webhook/payment", methods=["POST"])
def webhook_payment():

    provider = request.headers.get("X-Payment-Provider", "")
    if provider != "AcmePay":
        # Developer thinks this header is enough to trust the request.
        return "Invalid provider.", 403

    try:
        data = request.get_json(force=True)
    except Exception:
        return "Invalid JSON.", 400

    event = data.get("event")
    username = data.get("user")
    new_role = data.get("new_role")

    if event != "payment_succeeded":
        return "Ignored event.", 200

    if not username or not new_role:
        return "Missing fields.", 400

    # In a real app, this should verify a signature/HMAC.
    # Here, it just trusts the payload and updates the DB.
    if get_user_role(username) is None:
        return "Unknown user.", 400

    set_user_role(username, new_role)
    return f"Updated {username} to role {new_role}.", 200

if __name__ == "__main__":
    init_db()
    app.run(host="0.0.0.0", port=8000, debug=False)
