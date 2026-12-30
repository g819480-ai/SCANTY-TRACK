
import os
import re
import io
import ipaddress
import secrets
import hmac
import socket
from datetime import datetime, timezone
from functools import wraps
from urllib.parse import quote

import requests
import dns.resolver
import dns.reversename
import phonenumbers
from phonenumbers import carrier, geocoder, number_type, PhoneNumberType

from flask import (
    Flask, request, session, redirect, url_for,
    render_template_string, send_file, abort
)

from stolen_investigation import stolen_bp


app = Flask(__name__)
app.register_blueprint(stolen_bp)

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
body{background:#071426;color:white;font-family:Arial;padding:20px;margin:0}
h1,h2{color:#38bdf8}
h3{color:#d8eafa}
a{color:#38bdf8;text-decoration:none}
.card{background:#12243b;border:1px solid #23415f;padding:20px;
border-radius:15px;margin:15px 0}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:15px}
input,select,button{width:100%;padding:14px;margin-top:12px;
border:0;border-radius:9px;font-size:15px}
input,select{background:#eaf2fa;color:#102033}
button{background:#0284c7;color:white;font-weight:bold;cursor:pointer}
.result{background:#0b1d31;padding:13px;border-radius:9px;
margin-top:10px;overflow-wrap:anywhere;white-space:pre-wrap}
small,.muted{color:#a8bfd6}
label{display:block;margin-top:14px;color:#d8eafa}
textarea{background:#eaf2fa;color:#102033;font-family:Arial}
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
<p>Stolen Phone Investigation & Intelligence Platform</p>

<p>
<a href="/reports">Investigation Reports</a> |
<a href="/logout">Sign out</a>
</p>

<div class="grid">

<div class="card">
<h2>01 — Phone Intelligence</h2>
<p>Number validation, country and carrier information.</p>
<a href="/phone">Open tool →</a>
</div>

<div class="card">
<h2>02 — Email Intelligence</h2>
<p>Email format, domain and mail-server checks.</p>
<a href="/email">Open tool →</a>
</div>

<div class="card">
<h2>03 — IP Intelligence</h2>
<p>Approximate public IP location and network information.</p>
<a href="/ip">Open tool →</a>
</div>

<div class="card">
<h2>04 — Phone Recovery Centre</h2>
<p>Official Android and iPhone recovery services and GPS tools.</p>
<a href="/gps">Open tool →</a>
</div>

<div class="card">
<h2>05 — Public OSINT</h2>
<p>Checks for publicly accessible username profiles.</p>
<a href="/osint">Open tool →</a>
</div>

<div class="card">
<h2>06 — Investigation Reports</h2>
<p>Review and download investigation results.</p>
<a href="/reports">Open tool →</a>
</div>

<div class="card">
<h2>07 — Network Intelligence</h2>
<p>DNS, reverse DNS, domain and IP network checks.</p>
<a href="/network">Open tool →</a>
</div>

<div class="card">
<h2>08 — Stolen Phone Investigation</h2>
<p>Open a recovery case, record evidence and download a case report. IMEI optional.</p>
<a href="/investigation">Open investigation →</a>
</div>

</div>
"""


def csrf_token():
    if "csrf" not in session:
        session["csrf"] = secrets.token_hex(24)
    return session["csrf"]


def check_csrf():
    if not hmac.compare_digest(
        str(request.form.get("csrf", "")),
        str(session.get("csrf", ""))
    ):
        abort(400, "Invalid form submission. Reload and try again.")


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
    <p>
    <a href="/">Dashboard</a> |
    <a href="/investigation">Stolen Phone Investigation</a> |
    <a href="/reports">Reports</a> |
    <a href="/logout">Sign out</a>
    </p>
    <div class="card"><h2>""" + title + """</h2>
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


@app.route("/")
@login_required
def dashboard():
    return render_template_string(DASHBOARD)


@app.route("/login", methods=["GET", "POST"])
def login():
    error = ""

    if request.method == "POST":
        check_csrf()
        supplied = request.form.get("password", "")

        if hmac.compare_digest(supplied, PASSWORD):
            session.clear()
            session.permanent = True
            session["authenticated"] = True
            return redirect(url_for("dashboard"))

        error = "Incorrect password."

    return render_template_string(
        LOGIN,
        error=error,
        csrf=csrf_token()
    )


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))


@app.route("/phone", methods=["GET", "POST"])
@login_required
def phone():
    content = """
    <p>Check phone numbering information.</p>

    <form method="POST">
    <input type="hidden" name="csrf" value="{{ csrf }}">

    <input name="phone" type="tel"
    placeholder="+233205646292"
    value="{{ phone }}" required>

    <select name="region">
    {% for code,name in regions %}
    <option value="{{ code }}"
    {% if region == code %}selected{% endif %}>
    {{ name }}
    </option>
    {% endfor %}
    </select>

    <button>Check Number</button>
    </form>

    {% if error %}<p>{{ error }}</p>{% endif %}

    {% for label,value in results %}
    <div class="result"><b>{{ label }}</b><br>{{ value }}</div>
    {% endfor %}

    <p class="muted">
    Numbering data cannot establish a phone's live location.
    </p>
    """

    results, error, value, region = [], "", "", "GH"

    if request.method == "POST":
        check_csrf()

        value = request.form.get("phone", "").strip()
        region = request.form.get("region", "GH")

        try:
            number = phonenumbers.parse(value, region)
            valid = phonenumbers.is_valid_number(number)

            types = {
                PhoneNumberType.MOBILE: "Mobile",
                PhoneNumberType.FIXED_LINE: "Fixed line",
                PhoneNumberType.FIXED_LINE_OR_MOBILE: "Fixed line or mobile",
                PhoneNumberType.TOLL_FREE: "Toll-free",
                PhoneNumberType.VOIP: "VoIP",
                PhoneNumberType.UNKNOWN: "Unknown"
            }

            results = [
                ("International format", phonenumbers.format_number(
                    number,
                    phonenumbers.PhoneNumberFormat.INTERNATIONAL
                )),
                ("Country", geocoder.description_for_number(number, "en") or "Unavailable"),
                ("Calling code", "+" + str(number.country_code)),
                ("Possible", "Yes" if phonenumbers.is_possible_number(number) else "No"),
                ("Valid", "Yes" if valid else "No"),
                ("Number type", types.get(number_type(number), "Other")),
                ("Carrier data", carrier.name_for_number(number, "en") or "Unavailable")
            ]

            save_report(
                "Phone Intelligence",
                [f"{a}: {b}" for a, b in results]
            )

        except phonenumbers.NumberParseException:
            error = "Unable to read that number. Check the number and country."

    return page(
        "Phone Intelligence",
        content,
        phone=value,
        region=region,
        regions=[
            ("GH", "Ghana"),
            ("KE", "Kenya"),
            ("NG", "Nigeria"),
            ("US", "United States"),
            ("GB", "United Kingdom")
        ],
        results=results,
        error=error
    )


@app.route("/email", methods=["GET", "POST"])
@login_required
def email():
    content = """
    <p>Check email format, domain and mail-server records.</p>

    <form method="POST">
    <input type="hidden" name="csrf" value="{{ csrf }}">
    <input type="email" name="email"
    placeholder="example@gmail.com"
    value="{{ address }}" required>
    <button>Check Email</button>
    </form>

    {% if error %}<p>{{ error }}</p>{% endif %}

    {% for label,value in results %}
    <div class="result"><b>{{ label }}</b><br>{{ value }}</div>
    {% endfor %}

    <p class="muted">
    DNS records do not identify an email owner's location.
    </p>
    """

    results, error, address = [], "", ""

    if request.method == "POST":
        check_csrf()
        address = request.form.get("email", "").strip()

        if not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", address):
            error = "Enter a valid email format."
        else:
            domain = address.rsplit("@", 1)[1].lower()

            results.extend([
                ("Email format", "Valid format"),
                ("Domain", domain)
            ])

            try:
                records = dns.resolver.resolve(domain, "MX", lifetime=5)
                mx = sorted(
                    (r.preference, str(r.exchange).rstrip("."))
                    for r in records
                )

                results.append((
                    "MX records",
                    "\n".join(f"{priority} — {host}" for priority, host in mx)
                ))

            except Exception:
                results.append((
                    "MX records",
                    "No records found or lookup unavailable"
                ))

            save_report(
                "Email Intelligence",
                [f"{a}: {b}" for a, b in results]
            )

    return page(
        "Email Intelligence",
        content,
        address=address,
        results=results,
        error=error
    )


@app.route("/ip", methods=["GET", "POST"])
@login_required
def ip():
    content = """
    <p>Check approximate public IP information.</p>

    <form method="POST">
    <input type="hidden" name="csrf" value="{{ csrf }}">
    <input name="address" placeholder="8.8.8.8"
    value="{{ address }}" required>
    <button>Lookup IP</button>
    </form>

    {% if error %}<p>{{ error }}</p>{% endif %}

    {% for label,value in results %}
    <div class="result"><b>{{ label }}</b><br>{{ value }}</div>
    {% endfor %}

    <p class="muted">
    IP location is approximate, not an exact address.
    </p>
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

            if not data.get("success"):
                raise ValueError("IP lookup was unsuccessful.")

            connection = data.get("connection") or {}

            results = [
                ("IP", data.get("ip", address)),
                ("Country", data.get("country", "Unavailable")),
                ("Region", data.get("region", "Unavailable")),
                ("City", data.get("city", "Unavailable")),
                ("Coordinates", f'{data.get("latitude")}, {data.get("longitude")}'),
                ("ISP", connection.get("isp", "Unavailable")),
                ("Organization", connection.get("org", "Unavailable")),
                ("ASN", connection.get("asn", "Unavailable"))
            ]

            save_report(
                "IP Intelligence",
                [f"{a}: {b}" for a, b in results]
            )

        except ValueError as exc:
            error = str(exc)

        except Exception:
            error = "IP lookup failed. Check the address and try again."

    return page(
        "IP Intelligence",
        content,
        address=address,
        results=results,
        error=error
    )


@app.route("/gps")
@login_required
def gps():
    content = """
    <style>
    .recovery-grid {
        display: grid;
        grid-template-columns: repeat(auto-fit, minmax(230px, 1fr));
        gap: 16px;
        margin: 20px 0;
    }

    .recovery-card {
        background: #102b49;
        border: 1px solid #23415f;
        border-radius: 14px;
        padding: 18px;
    }

    .recovery-card h3 {
        color: #38bdf8;
        margin-top: 0;
    }

    .recovery-card p {
        color: #c1d4e8;
        line-height: 1.6;
    }

    .recovery-link {
        display: inline-block;
        background: #0284c7;
        color: white;
        padding: 12px 15px;
        border-radius: 9px;
        font-weight: bold;
        margin-top: 8px;
    }

    .gps-result {
        background: #0b1d31;
        padding: 16px;
        border-radius: 10px;
        margin-top: 15px;
        line-height: 1.8;
        overflow-wrap: anywhere;
    }

    .recovery-warning {
        background: #172e45;
        border: 1px solid #315675;
        padding: 15px;
        border-radius: 10px;
        margin-top: 20px;
        line-height: 1.7;
        color: #cce6ff;
    }
    </style>

    <h2>Phone Recovery Centre</h2>

    <p>
    Recover missing Android and iPhone devices through their
    official location services.
    </p>

    <div class="recovery-grid">

        <div class="recovery-card">
            <h3>Android Recovery</h3>

            <p>
            Use Google Find Hub to locate an eligible missing
            Android phone, play a sound, secure it or erase it.
            </p>

            <a class="recovery-link"
               href="https://android.com/find"
               target="_blank"
               rel="noopener noreferrer">
               Open Google Find Hub ↗
            </a>
        </div>

        <div class="recovery-card">
            <h3>iPhone Recovery</h3>

            <p>
            Use Apple Find My to locate an eligible missing
            iPhone, mark it as lost or erase it.
            </p>

            <a class="recovery-link"
               href="https://www.icloud.com/find"
               target="_blank"
               rel="noopener noreferrer">
               Open Apple Find My ↗
            </a>
        </div>

    </div>

    <h3>GPS Device Test & Place Identification</h3>

    <p>
    This reads the GPS position of the device currently
    opening SCANTY TRACK. After you approve the browser's
    location request, SCANTY TRACK can identify the nearest
    mapped place using those coordinates.
    </p>

    <button type="button" id="gpsbutton" onclick="getLocation()">
        Read GPS & Identify Place
    </button>

    <div id="gpsresult" class="gps-result" aria-live="polite">
        No GPS reading yet.
    </div>

    <div class="recovery-warning">
        <strong>Location information:</strong>
        You must approve the browser's location request.
        Coordinates are sent directly from this browser to the
        BigDataCloud reverse-geocoding service. The result is an estimate
        based on map data, not proof of an exact address.
        This does not secretly locate another phone or bypass
        its security. Never enter your Google or Apple password
        into this platform.
    </div>

    <p class="muted">
    Place identification is provided by BigDataCloud.
    </p>

    <script>
    async function getLocation() {
        const box = document.getElementById("gpsresult");
        const button = document.getElementById("gpsbutton");

        if (!navigator.geolocation) {
            box.textContent = "GPS is not supported by this browser.";
            return;
        }

        button.disabled = true;
        button.textContent = "Reading GPS...";
        box.textContent = "Requesting location permission...";

        navigator.geolocation.getCurrentPosition(
            async function(position) {
                const latitude = position.coords.latitude;
                const longitude = position.coords.longitude;
                const accuracy = position.coords.accuracy;

                box.textContent = "Identifying your mapped location...";

                try {
                    const params = new URLSearchParams({
                        latitude: latitude,
                        longitude: longitude,
                        localityLanguage: "en"
                    });

                    const response = await fetch(
                        "https://api.bigdatacloud.net/data/reverse-geocode-client?" +
                        params.toString()
                    );

                    if (!response.ok) {
                        throw new Error("Map service returned HTTP " + response.status);
                    }

                    const data = await response.json();

                    box.replaceChildren();

                    function addLine(label, value) {
                        const p = document.createElement("p");
                        const strong = document.createElement("strong");

                        strong.textContent = label + ": ";
                        p.appendChild(strong);
                        p.appendChild(
                            document.createTextNode(value || "Unavailable")
                        );
                        box.appendChild(p);
                    }

                    addLine("Latitude", latitude.toFixed(6));
                    addLine("Longitude", longitude.toFixed(6));
                    addLine(
                        "GPS accuracy",
                        "Approximately " + Math.round(accuracy) + " metres"
                    );
                    addLine("Town / city", data.city || data.locality);
                    addLine("Locality", data.locality);
                    addLine("Region", data.principalSubdivision);
                    addLine("Country", data.countryName);

                    const map = document.createElement("a");
                    map.href = "https://www.google.com/maps?q=" +
                        encodeURIComponent(latitude + "," + longitude);
                    map.target = "_blank";
                    map.rel = "noopener noreferrer";
                    map.textContent = "Open actual GPS coordinates in Google Maps";

                    box.appendChild(document.createElement("br"));
                    box.appendChild(map);

                } catch (error) {
                    box.textContent =
                        "GPS succeeded, but place identification failed: " +
                        error.message;
                } finally {
                    button.disabled = false;
                    button.textContent = "Read GPS & Identify Place";
                }
            },

            function(error) {
                box.textContent = "GPS unavailable: " + error.message;
                button.disabled = false;
                button.textContent = "Read GPS & Identify Place";
            },

            {
                enableHighAccuracy: true,
                timeout: 20000,
                maximumAge: 0
            }
        );
    }
    </script>
    """

    return page("Phone Recovery Centre", content)


@app.route("/osint", methods=["GET", "POST"])
@login_required
def osint():
    content = """
    <p>Check publicly accessible username profile pages.</p>

    <form method="POST">
    <input type="hidden" name="csrf" value="{{ csrf }}">
    <input name="username" placeholder="Public username"
    value="{{ username }}" required>
    <button>Check Profiles</button>
    </form>

    {% if error %}<p>{{ error }}</p>{% endif %}

    {% for label,value in results %}
    <div class="result"><b>{{ label }}</b><br>{{ value }}</div>
    {% endfor %}

    <p class="muted">
    A responding page does not prove identity or account ownership.
    </p>
    """

    results, error, username = [], "", ""

    if request.method == "POST":
        check_csrf()

        username = request.form.get("username", "").strip().lstrip("@")

        if not re.fullmatch(r"[A-Za-z0-9._-]{1,30}", username):
            error = "Invalid username format."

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
                        url,
                        timeout=8,
                        allow_redirects=True,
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
                    results.append((name, "Connection failed | " + url))

            save_report(
                "Public OSINT",
                [f"{a}: {b}" for a, b in results]
            )

    return page(
        "Public OSINT",
        content,
        username=username,
        results=results,
        error=error
    )


@app.route("/network", methods=["GET", "POST"])
@login_required
def network():
    content = """
    <p>Inspect public DNS and network information for a domain or public IP.</p>

    <form method="POST">
    <input type="hidden" name="csrf" value="{{ csrf }}">
    <input name="target" placeholder="example.com or 8.8.8.8"
    value="{{ target }}" required>
    <button>Investigate Network</button>
    </form>

    {% if error %}<p>{{ error }}</p>{% endif %}

    {% for label,value in results %}
    <div class="result"><b>{{ label }}</b><br>{{ value }}</div>
    {% endfor %}

    <p class="muted">
    Only public DNS information is queried. This tool does not access
    private networks, devices or mobile operator records.
    </p>
    """

    results, error, target = [], "", ""

    if request.method == "POST":
        check_csrf()
        target = request.form.get("target", "").strip()

        try:
            try:
                parsed_ip = ipaddress.ip_address(target)

                if not parsed_ip.is_global:
                    raise ValueError(
                        "Private or reserved IP addresses are not supported."
                    )

                results.append(("Target type", "Public IP address"))
                results.append(("IP address", str(parsed_ip)))

                try:
                    ptr_name = dns.reversename.from_address(str(parsed_ip))
                    ptr_records = dns.resolver.resolve(
                        ptr_name, "PTR", lifetime=5
                    )

                    results.append((
                        "Reverse DNS",
                        ", ".join(
                            str(record).rstrip(".")
                            for record in ptr_records
                        )
                    ))

                except Exception:
                    results.append((
                        "Reverse DNS",
                        "No PTR record found or lookup unavailable"
                    ))

                try:
                    response = requests.get(
                        "https://ipwho.is/" + quote(str(parsed_ip), safe=":."),
                        timeout=8
                    )

                    data = response.json()

                    if data.get("success"):
                        connection = data.get("connection") or {}

                        results.extend([
                            ("ISP", connection.get("isp", "Unavailable")),
                            ("Organization", connection.get("org", "Unavailable")),
                            ("ASN", connection.get("asn", "Unavailable")),
                            ("Approximate country", data.get("country", "Unavailable"))
                        ])

                except Exception:
                    results.append((
                        "Network provider details",
                        "Lookup unavailable"
                    ))

            except ValueError as ip_error:
                if "Private or reserved" in str(ip_error):
                    raise

                domain = target.rstrip(".").lower()

                if len(domain) > 253 or not re.fullmatch(
                    r"(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)(?:\.(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?))+\Z",
                    domain
                ):
                    raise ValueError(
                        "Enter a valid public domain name or public IP."
                    )

                results.append(("Target type", "Domain"))
                results.append(("Domain", domain))

                for record_type in ("A", "AAAA", "MX", "NS", "TXT"):
                    try:
                        answers = dns.resolver.resolve(
                            domain, record_type, lifetime=5
                        )

                        values = [str(item) for item in answers]

                        results.append((
                            record_type + " records",
                            "\n".join(values)
                        ))

                    except dns.resolver.NoAnswer:
                        results.append((
                            record_type + " records",
                            "No records"
                        ))

                    except dns.resolver.NXDOMAIN:
                        raise ValueError("This domain does not exist.")

                    except Exception:
                        results.append((
                            record_type + " records",
                            "Unavailable"
                        ))

                try:
                    results.append((
                        "Reverse DNS of first IPv4",
                        socket.gethostbyname_ex(domain)[0]
                    ))

                except Exception:
                    results.append(("Reverse DNS", "Unavailable"))

            save_report(
                "Network Intelligence",
                [f"{a}: {b}" for a, b in results]
            )

        except ValueError as exc:
            error = str(exc)

        except Exception:
            error = "Network investigation failed. Check the target and try again."

    return page(
        "Network Intelligence",
        content,
        target=target,
        results=results,
        error=error
    )


@app.route("/reports")
@login_required
def reports():
    reports_list = session.get("reports", [])

    content = """
    <p>Reports are temporarily stored in your signed browser session.</p>

    <p><a href="/reports/download">Download report</a></p>

    <form method="POST" action="/reports/clear">
    <input type="hidden" name="csrf" value="{{ csrf }}">
    <button>Clear Report History</button>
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

    return page(
        "Investigation Reports",
        content,
        reports_list=reports_list
    )


@app.route("/reports/download")
@login_required
def download_report():
    reports_list = session.get("reports", [])

    if not reports_list:
        return "No reports available.", 404

    output = [
        "SCANTY TRACK — INVESTIGATION REPORT",
        "Generated: " + datetime.now(timezone.utc).strftime(
            "%Y-%m-%d %H:%M UTC"
        ),
        "Results are informational and may require independent verification.",
        ""
    ]

    for report in reports_list:
        output.extend([
            report["title"],
            report["date"],
            *report["lines"],
            ""
        ])

    file_data = io.BytesIO("\n".join(output).encode("utf-8"))

    return send_file(
        file_data,
        mimetype="text/plain",
        as_attachment=True,
        download_name="scanty-track-report.txt"
    )


@app.route("/reports/clear", methods=["POST"])
@login_required
def clear_reports():
    check_csrf()
    session.pop("reports", None)
    return redirect(url_for("reports"))


@app.route("/health")
def health():
    return {
        "status": "ok",
        "app": "SCANTY TRACK"
    }


if __name__ == "__main__":
    app.run()
