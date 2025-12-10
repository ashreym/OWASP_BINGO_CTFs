from flask import Flask, request, render_template_string, redirect, session
import sqlite3
import os

app = Flask(__name__)
app.secret_key = "dev-secret-key"

FLAG = os.getenv("FLAG", "FLAG_NOT_SET")

LOGIN_PAGE = """
<!doctype html>
<title>Shadow Archives Login</title>
<h2>Login</h2>
<form method="POST">
  <input name="username" placeholder="Username">
  <br><br>
  <input name="password" type="password" placeholder="Password">
  <br><br>
  <button type="submit">Login</button>
</form>
<p>{{ error }}</p>
"""

ADMIN_PAGE = """
<h1>Admin Panel</h1>
<p>Welcome, admin!</p>
<p>Flag: {{ flag }}</p>
"""

def init_db():
    conn = sqlite3.connect("shadow.db")
    c = conn.cursor()
    c.execute("DROP TABLE IF EXISTS users")
    c.execute("CREATE TABLE users (username TEXT, password TEXT)")
    # Admin account
    c.execute("INSERT INTO users VALUES ('admin', 'supersecret')")
    conn.commit()
    conn.close()

@app.route("/", methods=["GET", "POST"])
def login():
    error = ""
    if request.method == "POST":
        username = request.form.get("username","")
        password = request.form.get("password","")

        # 🚨 Vulnerable query (SQL Injection)
        query = f"SELECT * FROM users WHERE username = '{username}' AND password = '{password}'"

        conn = sqlite3.connect("shadow.db")
        c = conn.cursor()
        try:
            c.execute(query)
            user = c.fetchone()
        except Exception as e:
            error = "SQL error: " + str(e)
            user = None

        conn.close()

        if user:
            session["user"] = user[0]
            return redirect("/admin")
        else:
            error = "Invalid username or password"

    return render_template_string(LOGIN_PAGE, error=error)

@app.route("/admin")
def admin():
    if session.get("user") == "admin":
        return render_template_string(ADMIN_PAGE, flag=FLAG)
    return "Access denied."

if __name__ == "__main__":
    init_db()
    app.run(debug=False)
