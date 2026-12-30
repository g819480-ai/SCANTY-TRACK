
import os
from functools import wraps

import phonenumbers
from phonenumbers import carrier, geocoder, number_type, PhoneNumberType

from flask import (
    Flask, request, session, redirect,
    url_for, render_template_string
)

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

BASE_STYLE = """
<meta name="viewport" content="width=device-width, initial-scale=1">
<style>
body{background:#071426;color:white;font-family:Arial;padding:24px;margin:0}
h1,h2{color:#38bdf8}
a{color:#38bdf8}
.card{background:#12243b;border:1px solid #23415f;padding:20px;
border-radius:15px;margin:15px 0}
input,select,button{box-sizing:border-box;width:100%;padding:14px;
margin-top:12px;border:0;border-radius:9px}
button{background:#0284c7;color:white;font-weight:bold}
.result{background:#0b1d31;padding:14px;border-radius:10px;margin-top:10px}
small{color:#a8bfd6}
</style>
"""

LOGIN = BASE_STYLE + """
<div class="card" style="max-width:380px;margin:60px auto">
<h2>SCANTY TRACK</h2>
<p>Secure dashboard access</p>
<form method="POST">
<input type="password" name="password"
placeholder="Access password" required>
<button type="submit">Sign in</button>
<p>{{ error }}</p>
</form>
</div>
"""

DASHBOARD = BASE_STYLE + """
<h1>SCANTY TRACK</h1>
<p>Location & Intelligence Platform</p>
<p><a href="/logout">Sign out</a></p>

<div class="card">
<h2>01 — Phone Intelligence</h2>
<p>Check phone number format, country, validity and available carrier data.</p>
<a href="/phone">Open Phone Intelligence →</a>
</div>

<div class="card"><h2>02 — Email Intelligence</h2>
<p>Email domain and mail-server checks.</p>
<small>Coming soon</small></div>

<div class="card"><h2>03 — IP Intelligence</h2>
<p>Approximate IP address information.</p>
<small>Coming soon</small></div>

<div class="card"><h2>04 — Authorized GPS</h2>
<p>Location sharing from consenting devices.</p>
<small>Coming soon</small></div>

<div class="card"><h2>05 — Public OSINT</h2>
<p>Checks of publicly available usernames and profiles.</p>
<small>Coming soon</small></div>

<div class="card"><h2>06 — Investigation Reports</h2>
<p>Reports from permitted intelligence checks.</p>
<small>Coming soon</small></div>
"""

PHONE_PAGE = BASE_STYLE + """
<h1>Phone Intelligence</h1>
<p>Validate a phone number and view available numbering information.</p>

<div class="card">
<form method="POST">
<label>Phone number</label>
<input type="tel" name="phone"
placeholder="+233205646292"
value="{{ phone }}" required>

<label>Default country if no country code is entered</label>
<select name="region">
<option value="GH" {% if region == "GH" %}selected{% endif %}>Ghana</option>
<option value="KE" {% if region == "KE" %}selected{% endif %}>Kenya</option>
<option value="NG" {% if region == "NG" %}selected{% endif %}>Nigeria</option>
<option value="US" {% if region == "US" %}selected{% endif %}>United States</option>
<option value="GB" {% if region == "GB" %}selected{% endif %}>United Kingdom</option>
</select>

<button type="submit">Check Number</button>
</form>
</div>

{% if error %}
<div class="card"><p>{{ error }}</p></div>
{% endif %}

{% if result %}
<div class="card">
<h2>Lookup Results</h2>
{% for label, value in result %}
<div class="result">
<strong>{{ label }}</strong><br>{{ value }}
</div>
{% endfor %}
</div>
{% endif %}

<p><small>Carrier information reflects numbering data and may not identify the current network operator. This tool does not locate a person's device.</small></p>
<p><a href="/">← Back to Dashboard</a></p>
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


@app.route("/phone", methods=["GET", "POST"])
@login_required
def phone():
    phone_value = ""
    region = "GH"
    result = None
    error = ""

    if request.method == "POST":
        phone_value = request.form.get("phone", "").strip()
        region = request.form.get("region", "GH")

        try:
            parsed = phonenumbers.parse(phone_value, region)

            valid = phonenumbers.is_valid_number(parsed)
            possible = phonenumbers.is_possible_number(parsed)

            type_names = {
                PhoneNumberType.FIXED_LINE: "Fixed line",
                PhoneNumberType.MOBILE: "Mobile",
                PhoneNumberType.FIXED_LINE_OR_MOBILE: "Fixed line or mobile",
                PhoneNumberType.TOLL_FREE: "Toll-free",
                PhoneNumberType.PREMIUM_RATE: "Premium rate",
                PhoneNumberType.VOIP: "VoIP",
                PhoneNumberType.UNKNOWN: "Unknown"
            }

            detected_type = type_names.get(
                number_type(parsed), "Other / unknown"
            )

            country = geocoder.description_for_number(parsed, "en")
            network = carrier.name_for_number(parsed, "en")

            result = [
                ("International format",
                 phonenumbers.format_number(
                     parsed, phonenumbers.PhoneNumberFormat.INTERNATIONAL
                 )),
                ("Country / region", country or "Not available"),
                ("Country calling code", "+" + str(parsed.country_code)),
                ("Possible number", "Yes" if possible else "No"),
                ("Valid number", "Yes" if valid else "No"),
                ("Number type", detected_type),
                ("Original carrier data", network or "Not available")
            ]

        except phonenumbers.NumberParseException:
            error = "The number could not be read. Check the number and country selection."

    return render_template_string(
        PHONE_PAGE,
        phone=phone_value,
        region=region,
        result=result,
        error=error
    )


@app.route("/health")
def health():
    return {"status": "ok", "app": "SCANTY TRACK"}
