
import os
import re
import io
import ipaddress
import secrets
import hmac
from datetime import datetime, timezone
from functools import wraps
from urllib.parse import quote

import requests
import dns.resolver
import phonenumbers
from phonenumbers import carrier, geocoder, number_type, PhoneNumberType

from flask import (
    Flask, request, session, redirect, url_for,
    render_template_string, send_file, abort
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
    PERMANENT_SESSION_LIFETIME=1800,
    MAX_CONTENT_LENGTH=1024 * 1024
)

STYLE = """
<meta name="viewport" content="width=device-width, initial-scale=1">
<style>
*{box-sizing:border-box}
body{background:#071426;color:white;font-family:Arial,sans-serif;
padding:20px;margin:0}
h1,h2{color:#38bdf8}
a{color:#38bdf8;text-decoration:none}
a:hover{text-decoration:underline}
.card{background:#12243b;border:1px solid #23415f;
padding:20px;border-radius:15px;margin:15px 0}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:15px}
input,select,button{width:100%;padding:14px;margin-top:12px;
border:0;border-radius:9px;font-size:15px}
input,select{background:#eaf2fa;color:#102033}
button{background:#0284c7;color:white;font-weight:bold;cursor:pointer}
.result{background:#0b1d31;padding:13px;border-radius:9px;margin-top:10px;
overflow-wrap:anywhere}
small{color:#a8bfd6}
.muted{color:#a8bfd6}
</style>
"""

LOGIN = STYLE + """
<div class="card" style="max-width:380px;margin:60px auto">
<h1>SCANTY TRACK</h1>
<p>Secure dashboard access</p>
<form method="POST">
<input type="hidden" name="csrf" value="{{ csrf }}">
<input type="password" name="password" placeholder="Access password" required>
<button>Sign in</button>
<p>{{ error }}</p>
</form>
</div>
"""

DASHBOARD = STYLE + """
<h1>SCANTY TRACK</h1>
<p>Location & Intelligence Platform</p>
<p><a href="/reports">Investigation Reports</a> |
<a href="/logout">Sign out</a></p>

<div class="grid">
<div class="card">
<h2>01 — Phone Intelligence</h2>
<p>Validate numbers and view available numbering information.</p>
<a href="/phone">Open tool →</a>
</div>
<div class="card">
<h2>02 — Email Intelligence</h2>
<p>Check email format, domain and mail-server records.</p>
<a href="/email">Open tool →</a>
</div>
<div class="card">
<h2>03 — IP Intelligence</h2>
<p>View approximate public IP location and network information.</p>
<a href="/ip">Open tool →</a>
</div>
<div class="card">
<h2>04 — Authorized GPS</h2>
<p>Request the current device's location with its owner's permission.</p>
<a href="/gps">Open tool →</a>
</div>
<div class="card">
<h2>05 — Public OSINT</h2>
<p>Check publicly accessible username profile pages.</p>
<a href="/osint">Open tool →</a>
</div>
<div class="card">
<h2>06 — Investigation Reports</h2>
<p>Download reports from completed checks.</p>
<a href="/reports">Open tool →</a>
</div>
</div>
"""

def csrf_token():
    if "csrf" not in session:
        session["csrf"] = secrets.token_hex(24)
    return session["csrf"]


def valid_csrf():
    return hmac.compare_digest(
        str(request.form.get("csrf", "")),
        str(session.get("csrf", ""))
    )


def login_required(function):
    @wraps(function)
    def wrapper(*args, **kwargs):
        if not session.get("authenticated"):
            return redirect(url_for("login"))
        return function(*args, **kwargs)
    return wrapper


def page(title, content, **values):
    template = STYLE + """
    <h1>SCANTY TRACK</h1>
    <p><a href="/">Dashboard</a> |
    <a href="/reports">Reports</a> |
    <a href="/logout">Sign out</a></p>
    <div class="card">
    <h2>""" + title + """</h2>
    """ + content + """
    </div>
    """
    values.setdefault("csrf", csrf_token())
    return render_template_string(template, **values)


def save_report(title, lines):
    reports = session.get("reports", [])
    reports.append({
        "title": title,
        "date": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
        "lines": lines
    })
    session["reports"] = reports[-10:]


def check_csrf():
    if not valid_csrf():
        abort(400, "Invalid form submission. Reload the page and try again.")


@app.route("/")
@login_required
def dashboard():
    return render_template_string(DASHBOARD)


@app.route("/login", methods=["GET", "POST"])
def login():
    error = ""
    if request.method == "POST":
        if not valid_csrf():
            abort(400)
        supplied = request.form.get("password", "")
        if hmac.compare_digest(supplied, PASSWORD):
            session.clear()
            session.permanent = True
            session["authenticated"] = True
            return redirect(url_for("dashboard"))
        error = "Incorrect password."
    return render_template_string(LOGIN, error=error, csrf=csrf_token())


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))


@app.route("/phone", methods=["GET", "POST"])
@login_required
def phone():
    content = """
    <p>Validate a phone number and view available numbering information.</p>
    <form method="POST">
    <input type="hidden" name="csrf" value="{{ csrf }}">
    <input name="phone" type="tel" placeholder="+233205646292"
    value="{{ phone }}" required>
    <select name="region">
    {% for code, name in regions %}
    <option value="{{ code }}" {% if region == code %}selected{% endif %}>{{ name }}</option>
    {% endfor %}
    </select>
    <button>Check Number</button>
    </form>
    {% if error %}<p>{{ error }}</p>{% endif %}
    {% for label, value in results %}
    <div class="result"><b>{{ label }}</b><br>{{ value }}</div>
    {% endfor %}
    <p class="muted">Carrier information may reflect original number allocation,
    not the current network. This tool cannot locate a phone.</p>
    """
    results, error = [], ""
    value, region = "", "GH"
    if request.method == "POST":
        check_csrf()
        value = request.form.get("phone", "").strip()
        region = request.form.get("region", "GH")
        try:
            number = phonenumbers.parse(value, region)
            valid = phonenumbers.is_valid_number(number)
            possible = phonenumbers.is_possible_number(number)
            types = {
                PhoneNumberType.MOBILE: "Mobile",
                PhoneNumberType.FIXED_LINE: "Fixed line",
                PhoneNumberType.FIXED_LINE_OR_MOBILE: "Fixed line or mobile",
                PhoneNumberType.TOLL_FREE: "Toll-free",
                PhoneNumberType.VOIP: "VoIP",
                PhoneNumberType.PREMIUM_RATE: "Premium rate",
                PhoneNumberType.UNKNOWN: "Unknown"
            }
            results = [
                ("International format", phonenumbers.format_number(
                    number, phonenumbers.PhoneNumberFormat.INTERNATIONAL)),
                ("Country", geocoder.description_for_number(number, "en") or "Unavailable"),
                ("Calling code", "+" + str(number.country_code)),
                ("Possible", "Yes" if possible else "No"),
                ("Valid", "Yes" if valid else "No"),
                ("Number type", types.get(number_type(number), "Other")),
                ("Carrier data", carrier.name_for_number(number, "en") or "Unavailable")
            ]
            save_report("Phone Intelligence", [f"{a}: {b}" for a, b in results])
        except phonenumbers.NumberParseException:
            error = "Unable to read that number. Check the number and country."
    return page("Phone Intelligence", content, phone=value, region=region,
                regions=[("GH", "Ghana"), ("KE", "Kenya"), ("NG", "Nigeria"),
                         ("US", "United States"), ("GB", "United Kingdom")],
                results=results, error=error)


@app.route("/email", methods=["GET", "POST"])
@login_required
def email():
    content = """
    <p>Check an email address's format, domain and mail-server records.</p>
    <form method="POST">
    <input type="hidden" name="csrf" value="{{ csrf }}">
    <input type="email" name="email" placeholder="example@gmail.com"
    value="{{ address }}" required>
    <button>Check Email</button>
    </form>
    {% if error %}<p>{{ error }}</p>{% endif %}
    {% for label, value in results %}
    <div class="result"><b>{{ label }}</b><br>{{ value }}</div>
    {% endfor %}
    <p class="muted">MX records show mail-server configuration. They do not
    reveal the mailbox owner's identity or location.</p>
    """
    results, error, address = [], "", ""
    if request.method == "POST":
        check_csrf()
        address = request.form.get("email", "").strip()
        if not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", address):
            error = "Enter a valid email address format."
        else:
            domain = address.rsplit("@", 1)[1].lower()
            results.append(("Email format", "Valid format"))
            results.append(("Domain", domain))
            try:
                records = dns.resolver.resolve(domain, "MX", lifetime=5)
                mx = sorted(
                    [(r.preference, str(r.exchange).rstrip(".")) for r in records]
                )
                results.append(("MX records", "\n".join(
                    f"{priority} — {host}" for priority, host in mx
                )))
                results.append(("Mail server configured", "Yes"))
            except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
                results.append(("Mail server configured", "No MX record found"))
            except Exception:
                results.append(("Mail server configured", "Could not verify"))
            save_report("Email Intelligence", [f"{a}: {b}" for a, b in results])
    return page("Email Intelligence", content, address=address,
                results=results, error=error)


@app.route("/ip", methods=["GET", "POST"])
@login_required
def ip():
    content = """
    <p>Enter a public IP address to view approximate network information.</p>
    <form method="POST">
    <input type="hidden" name="csrf" value="{{ csrf }}">
    <input name="address" placeholder="8.8.8.8" value="{{ address }}" required>
    <button>Lookup IP</button>
    </form>
    {% if error %}<p>{{ error }}</p>{% endif %}
    {% for label, value in results %}
    <div class="result"><b>{{ label }}</b><br>{{ value }}</div>
    {% endfor %}
    <p class="muted">IP geolocation is approximate. It does not identify a
    person's exact address or prove who is using an IP.</p>
    """
    results, error, address = [], "", ""
    if request.method == "POST":
        check_csrf()
        address = request.form.get("address", "").strip()
        try:
            parsed = ipaddress.ip_address(address)
            if not parsed.is_global:
                raise ValueError("Only public IP addresses can be checked.")
            response = requests.get(
                "https://ipwho.is/" + quote(str(parsed), safe=":."),
                timeout=10,
                headers={"User-Agent": "SCANTY-TRACK/1.0"}
            )
            data = response.json()
            if not data.get("success", False):
                raise ValueError(data.get("message", "Lookup failed."))
            results = [
                ("IP address", data.get("ip", address)),
                ("Country", data.get("country", "Unavailable")),
                ("Region", data.get("region", "Unavailable")),
                ("City", data.get("city", "Unavailable")),
                ("Coordinates", f'{data.get("latitude", "—")}, {data.get("longitude", "—")}'),
                ("ISP", data.get("connection", {}).get("isp", "Unavailable")),
                ("Organization", data.get("connection", {}).get("org", "Unavailable"))
            ]
            save_report("IP Intelligence", [f"{a}: {b}" for a, b in results])
        except ValueError as exc:
            error = str(exc)
        except Exception:
            error = "IP lookup failed. Check the address or try again later."
    return page("IP Intelligence", content, address=address,
                results=results, error=error)


@app.route("/gps")
@login_required
def gps():
    content = """
    <p>This feature requests the location of the device currently using this
    browser. The device owner must approve the browser permission prompt.</p>
    <button onclick="getLocation()">Request my device location</button>
    <div id="gpsresult" class="result">No location requested yet.</div>
    <script>
    function getLocation(){
      const box=document.getElementById("gpsresult");
      if(!navigator.geolocation){
        box.textContent="Geolocation is not supported by this browser.";
        return;
      }
      box.textContent="Waiting for your permission...";
      navigator.geolocation.getCurrentPosition(
        function(pos){
          box.innerHTML="";
          const values=[
            ["Latitude",pos.coords.latitude],
            ["Longitude",pos.coords.longitude],
            ["Accuracy (metres)",pos.coords.accuracy]
          ];
          values.forEach(function(item){
            const p=document.createElement("p");
            p.textContent=item[0]+": "+item[1];
            box.appendChild(p);
          });
          const note=document.createElement("p");
          note.textContent="Location displayed on this device only. It has not been uploaded or saved.";
          box.appendChild(note);
        },
        function(err){
          box.textContent="Location unavailable: "+err.message;
        },
        {enableHighAccuracy:true,timeout:15000,maximumAge:0}
      );
    }
    </script>
    <p class="muted">Requires HTTPS and explicit permission. This page does
    not send GPS coordinates to SCANTY TRACK's server.</p>
    """
    return page("Authorized GPS", content)


@app.route("/osint", methods=["GET", "POST"])
@login_required
def osint():
    content = """
    <p>Check whether public profile pages respond for a username.</p>
    <form method="POST">
    <input type="hidden" name="csrf" value="{{ csrf }}">
    <input name="username" placeholder="Public username"
    value="{{ username }}" required>
    <button>Check Public Profiles</button>
    </form>
    {% if error %}<p>{{ error }}</p>{% endif %}
    {% for label, value in results %}
    <div class="result"><b>{{ label }}</b><br>{{ value }}</div>
    {% endfor %}
    <p class="muted">A responding page does not prove identity or account
    ownership. Some platforms block automated checks.</p>
    """
    results, error, username = [], "", ""
    if request.method == "POST":
        check_csrf()
        username = request.form.get("username", "").strip().lstrip("@")
        if not re.fullmatch(r"[A-Za-z0-9._-]{1,30}", username):
            error = "Use a username containing letters, numbers, dots, underscores or hyphens."
        else:
            profiles = {
                "GitHub": f"https://github.com/{quote(username)}",
                "Reddit": f"https://www.reddit.com/user/{quote(username)}/",
                "YouTube": f"https://www.youtube.com/@{quote(username)}",
                "TikTok": f"https://www.tiktok.com/@{quote(username)}",
                "Instagram": f"https://www.instagram.com/{quote(username)}/"
            }
            for name, url in profiles.items():
                try:
                    response = requests.get(
                        url, timeout=8, allow_redirects=True,
                        headers={"User-Agent": "Mozilla/5.0 SCANTY-TRACK"}
                    )
                    if response.status_code == 200:
                        status = "Page responded — verify manually"
                    elif response.status_code == 404:
                        status = "Page returned not found"
                    else:
                        status = f"Could not verify (HTTP {response.status_code})"
                    results.append((name, status + " | " + url))
                except requests.RequestException:
                    results.append((name, "Could not connect | " + url))
            save_report("Public OSINT", [f"{a}: {b}" for a, b in results])
    return page("Public OSINT", content, username=username,
                results=results, error=error)


@app.route("/reports")
@login_required
def reports():
    reports_list = session.get("reports", [])
    content = """
    <p>Reports are kept temporarily in your signed browser session.
    They are not stored in a permanent database.</p>
    <p><a href="/reports/download">Download report</a></p>
    <form method="POST" action="/reports/clear">
    <input type="hidden" name="csrf" value="{{ csrf }}">
    <button>Clear report history</button>
    </form>
    {% if reports_list %}
      {% for report in reports_list %}
      <div class="result">
      <b>{{ report.title }}</b><br>
      <small>{{ report.date }}</small>
      {% for line in report.lines %}
      <p>{{ line }}</p>
      {% endfor %}
      </div>
      {% endfor %}
    {% else %}
      <p>No reports yet. Complete a lookup first.</p>
    {% endif %}
    """
    return page("Investigation Reports", content, reports_list=reports_list)


@app.route("/reports/download")
@login_required
def download_report():
    reports_list = session.get("reports", [])
    if not reports_list:
        return "No reports available yet.", 404
    output = ["SCANTY TRACK — INVESTIGATION REPORT",
              "Generated: " + datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
              "These results are informational and may require independent verification.",
              ""]
    for report in reports_list:
        output.extend([report["title"], report["date"], *report["lines"], ""])
    file_data = io.BytesIO("\n".join(output).encode("utf-8"))
    return send_file(file_data, mimetype="text/plain",
                     as_attachment=True, download_name="scanty-track-report.txt")


@app.route("/reports/clear", methods=["POST"])
@login_required
def clear_reports():
    check_csrf()
    session.pop("reports", None)
    return redirect(url_for("reports"))


@app.route("/health")
def health():
    return {"status": "ok", "app": "SCANTY TRACK"}


if __name__ == "__main__":
    app.run()
