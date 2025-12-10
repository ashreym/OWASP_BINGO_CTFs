# app.py
import os
from flask import Flask, request, redirect, render_template_string, make_response
import jwt
from datetime import datetime, timedelta

from config import JWT_SECRET, JWT_ALGORITHM

app = Flask(__name__)

LOGIN_TEMPLATE = """
<!doctype html>
<title>Justice Portal</title>
<h1>Justice Portal Login</h1>
<p>Login as any user. Admins only can see the flag.</p>
<form method="POST">
    <label>Username: <input name="username"></label><br><br>
    <label>Password: <input name="password" type="password"></label><br><br>
    <button type="submit">Login</button>
</form>

{% if error %}
<p style="color:red;">{{ error }}</p>
{% endif %}

{% if token %}
<h2>Your JWT</h2>
<p><code>{{ token }}</code></p>
<p>Try this token in the <a href="/flag">/flag</a> page (sent as a cookie named <code>token</code>).</p>
{% endif %}
"""

FLAG_TEMPLATE = """
<!doctype html>
<title>Justice Portal – Flag</title>
<h1>Restricted Area</h1>
{% if error %}
<p style="color:red;">{{ error }}</p>
{% endif %}
{% if flag %}
<p><strong>Flag:</strong> {{ flag }}</p>
{% endif %}
"""

@app.route("/", methods=["GET"])
def index():
    return redirect("/login")

@app.route("/login", methods=["GET", "POST"])
def login():
    error = None
    token = None

    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        # In this challenge, there are no login-based admins.
        # Any username/password logs you in as a regular "user" role.
        if not username:
            error = "Username is required."
        else:
            token = create_jwt(username, role="user")

        if token:
            resp = make_response(
                render_template_string(LOGIN_TEMPLATE, error=error, token=token)
            )
            # Set token in cookie for convenience
            resp.set_cookie("token", token, httponly=True, samesite="Lax")
            return resp

    return render_template_string(LOGIN_TEMPLATE, error=error, token=token)

@app.route("/flag", methods=["GET"])
def flag():
    error = None
    flag_value = None

    token = request.cookies.get("token") or request.args.get("token")
    if not token:
        error = "No JWT provided. Log in first or provide ?token=..."
        return render_template_string(FLAG_TEMPLATE, error=error, flag=flag_value)

    try:
        payload = jwt.decode(token, JWT_SECRET, algorithms=[JWT_ALGORITHM])
    except jwt.InvalidTokenError as e:
        error = f"Invalid token: {str(e)}"
        return render_template_string(FLAG_TEMPLATE, error=error, flag=flag_value)

    # Check the role
    role = payload.get("role")
    if role != "admin":
        error = "Access denied: admin role required."
        return render_template_string(FLAG_TEMPLATE, error=error, flag=flag_value)

    # If we reach here, user is admin.
    # IMPORTANT: The flag is stored only in the server environment, not in the source code.
    flag_value = os.getenv("FLAG")
    if not flag_value:
        # Failsafe if the CTF infra forgot to set FLAG
        flag_value = "FLAG_NOT_SET_ON_SERVER"

    return render_template_string(FLAG_TEMPLATE, error=error, flag=flag_value)

def create_jwt(username, role="user"):
    now = datetime.utcnow()
    payload = {
        "sub": username,
        "role": role,
        "iat": now,
        "exp": now + timedelta(minutes=10),
    }
    token = jwt.encode(payload, JWT_SECRET, algorithm=JWT_ALGORITHM)
    # PyJWT 2.x returns a string already
    return token

if __name__ == "__main__":
    # For local dev / demo. In CTF infra you'll probably run via gunicorn or similar.
    app.run(host="0.0.0.0", port=8000, debug=False)
