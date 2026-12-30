
import os
from functools import wraps
from flask import Flask, request, session, redirect, url_for, render_template_string

app = Flask(__name__)

app.secret_key = os.environ.get("SECRET_KEY", "")
PASSWORD = os.environ.get("SCANTY_TRACK_PASSWORD", "")

if not app.secret_key or not PASSWORD:
    raise RuntimeError("Missing required environment variables.")

app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SECURE=True,
    SESSION_COOKIE_SAMESITE="Lax",
    PERMANENT_SESSION_LIFETIME=1800
)

LOGIN = """
<meta name="viewport" content="width=device-width, initial-scale=1">
<style>
body{background:#071426;color:white;font-family:Arial;display:grid;place-items:center;min-height:90vh}
form{background:#12243b;padding:30px;border-radius:18px;width:80%;max-width:350px}
input,button{box-sizing:border-box;width:100%;padding:14px;margin-top:14px;border:0;border-radius:9px}
button{background:#0284c7;color:white}
h2{color:#38bdf8}
</style>
<form method="POST">
<h2>SCANTY TRACK</h2>
<p>Secure dashboard access</p>
<input type="password" name="password" placeholder="Access password" required>
<button>Sign in</button>
<p>{{ error }}</p>
</form>
"""

DASHBOARD = """
<meta name="viewport" content="width=device-width, initial-scale=1">
<style>
body{background:#071426;color:white;font-family:Arial;padding:24px}
h1{color:#38bdf8}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(145px,1fr));gap:15px}
.card{background:#12243b;border:1px solid #23415f;padding:22px;border-radius:15px}
.card h2{color:#38bdf8}
a{color:#38bdf8}
</style>
<h1>SCANTY TRACK</h1>
<p>Location & Intelligence Platform</p>
<a href="/logout">Sign out</a>
<div class="grid">
<div class="card"><h2>01</h2>Phone Intelligence</div>
<div class="card"><h2>02</h2>Email Intelligence</div>
<div class="card"><h2>03</h2>IP Intelligence</div>
<div class="card"><h2>04</h2>Authorized GPS</div>
<div class="card"><h2>05</h2>Public OSINT</div>
<div class="card"><h2>06</h2>Investigation Reports</div>
</div>
"""

def login_required(function):
    @wraps(function)
    def wrapper(*args, **kwargs):
        if not session.get("authenticated"):
            return redirect(url_for("login"))
        return function(*args, **kwargs)
    return wrapper

@app.route("/")
@login_required
def dashboard():
    return render_template_string(DASHBOARD)

@app.route("/login", methods=["GET", "POST"])
def login():
    error = ""
    if request.method == "POST":
        if request.form.get("password", "") == PASSWORD:
            session.clear()
            session.permanent = True
            session["authenticated"] = True
            return redirect(url_for("dashboard"))
        error = "Incorrect password."
    return render_template_string(LOGIN, error=error)

@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))

@app.route("/health")
def health():
    return {"status": "ok", "app": "SCANTY TRACK"}
