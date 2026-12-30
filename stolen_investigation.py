
import io
import re
import secrets
import hmac
import hashlib
from datetime import datetime, timezone, timedelta

from flask import (
    Blueprint,
    request,
    session,
    redirect,
    url_for,
    render_template_string,
    abort,
    send_file,
    jsonify
)

from track_store import (
    init_db,
    create_case,
    list_cases,
    get_case,
    create_share,
    get_share_by_token_hash,
    list_shares_for_case,
    record_ip_estimate,
    update_share_location,
    stop_share
)


stolen_bp = Blueprint("stolen_investigation", __name__)

_db_initialized = False


def ensure_database():
    global _db_initialized

    if not _db_initialized:
        init_db()
        _db_initialized = True


def csrf_token():
    if "csrf" not in session:
        session["csrf"] = secrets.token_hex(24)

    return session["csrf"]


def verify_csrf():
    if not hmac.compare_digest(
        str(request.form.get("csrf", "")),
        str(session.get("csrf", ""))
    ):
        abort(400, "Invalid form submission. Reload and try again.")


def token_hash(token):
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def load_valid_share(token):
    if not re.fullmatch(r"[A-Za-z0-9_-]{32,100}", token or ""):
        return None

    share = get_share_by_token_hash(token_hash(token))

    if not share:
        return None

    if share.get("stopped_at"):
        return None

    if share["expires_at"] <= datetime.now(timezone.utc):
        return None

    return share


@stolen_bp.before_request
def protect_investigation():
    ensure_database()

    # Recovery links are public, but the investigator dashboard is private.
    if request.path.startswith("/share/"):
        return None

    if not session.get("authenticated"):
        return redirect(url_for("login"))


PAGE = """
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>SCANTY TRACK Investigation</title>
<style>
*{box-sizing:border-box}
body{
    margin:0;padding:20px;background:#061426;color:#edf6ff;
    font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Arial,sans-serif
}
.container{max-width:850px;margin:auto}
a{color:#65c5ff;text-decoration:none}
.nav{display:flex;justify-content:space-between;gap:15px;flex-wrap:wrap}
.card{
    background:#102b49;border:1px solid #23415f;
    border-radius:15px;padding:20px;margin:17px 0
}
h1,h2{color:#38bdf8}
p{line-height:1.6;color:#c1d4e8}
label{display:block;margin-top:14px;color:#d8eafa}
input,textarea,button{
    display:block;width:100%;padding:13px;margin-top:8px;
    border:0;border-radius:9px;font-size:15px
}
input,textarea{background:#eaf2fa;color:#102033}
textarea{min-height:100px}
button{background:#0284c7;color:white;font-weight:bold;cursor:pointer}
button.secondary{background:#23415f}
.case{background:#091d32;border:1px solid #23415f;
    padding:16px;border-radius:12px;margin-top:12px}
.notice{
    padding:14px;border:1px solid #315675;
    border-radius:10px;background:#172e45;color:#cce6ff
}
.success{padding:14px;background:#123d35;border-radius:10px}
.error{color:#ffaaaa}
.linkbox{overflow-wrap:anywhere;background:#071426;padding:12px;border-radius:8px}
small{color:#a8bfd6}
</style>
</head>
<body>
<div class="container">

<div class="nav">
    <h1>SCANTY TRACK</h1>
    <p><a href="/">Dashboard</a> |
    <a href="/reports">Reports</a> |
    <a href="/logout">Sign out</a></p>
</div>

<div class="card">
<h2>Stolen Phone Investigation</h2>
<p>Create a case and generate a recovery link that clearly explains
what information the visitor may choose to share.</p>

{% if error %}
<p class="error">{{ error }}</p>
{% endif %}

{% if created %}
<div class="success">
<strong>Case created: {{ created }}</strong>
</div>
{% endif %}

{% if share_link %}
<div class="notice">
<strong>Recovery link created</strong>
<p class="linkbox" id="shareurl">{{ share_link }}</p>
<button type="button" onclick="copyShare()">Copy recovery link</button>
<small>This link expires seven days after creation.</small>
</div>
{% endif %}

<form method="POST">
<input type="hidden" name="csrf" value="{{ csrf }}">

<label>Victim contact number</label>
<input name="contact" maxlength="30" placeholder="+233...">

<label>Number used in missing phone</label>
<input name="phone" maxlength="30" placeholder="+233...">

<label>Phone brand</label>
<input name="brand" maxlength="60" placeholder="Samsung, Apple, Tecno...">

<label>Phone model</label>
<input name="model" maxlength="80" placeholder="Phone model">

<label>IMEI (optional)</label>
<input name="imei" inputmode="numeric" maxlength="16"
       placeholder="14 to 16 digits">

<label>Last known area</label>
<input name="last_area" maxlength="120"
       placeholder="Town, neighbourhood or landmark">

<label>When was it last seen?</label>
<input name="last_seen" type="datetime-local">

<label>Incident description and evidence</label>
<textarea name="details" maxlength="2000"
placeholder="Describe what happened. Do not enter passwords or recovery codes."></textarea>

<button type="submit">Create Investigation Case</button>
</form>
</div>

<h2>Investigation Cases</h2>

{% for item in cases %}
<div class="case">
<strong>{{ item.reference }}</strong>
<p>{{ item.brand or "Unknown brand" }}
{{ item.model or "" }}</p>
<p>Phone: {{ item.phone or "Not provided" }}</p>
<p>Last known area: {{ item.last_area or "Not provided" }}</p>
<p>IMEI: {{ "Provided" if item.imei else "Not provided" }}</p>

<form method="POST"
      action="{{ url_for('stolen_investigation.create_recovery_link', reference=item.reference) }}">
<input type="hidden" name="csrf" value="{{ csrf }}">
<button type="submit">Create Recovery Link</button>
</form>

<a href="{{ url_for('stolen_investigation.download_case', reference=item.reference) }}">
Download case report
</a>

{% for share in shares.get(item.reference, []) %}
<p><small>
Recovery link created:
{{ share.created_at.strftime("%Y-%m-%d %H:%M UTC") }}
{% if share.stopped_at %} — Stopped
{% elif share.expires_at <= now %} — Expired
{% else %} — Active{% endif %}
</small></p>
{% endfor %}
</div>
{% else %}
<div class="card">No investigation cases yet.</div>
{% endfor %}

</div>

<script>
function copyShare() {
    const value = document.getElementById("shareurl").textContent;
    navigator.clipboard.writeText(value)
        .then(() => alert("Recovery link copied."));
}
</script>
</body>
</html>
"""


SHARE_PAGE = """
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Location Information | SCANTY TRACK</title>
<style>
*{box-sizing:border-box}
body{
    margin:0;padding:20px;background:#061426;color:#edf6ff;
    font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Arial,sans-serif
}
main{max-width:600px;margin:35px auto}
.card{
    background:#102b49;border:1px solid #23415f;
    border-radius:16px;padding:22px;margin:15px 0
}
h1,h2{color:#38bdf8}
p{line-height:1.7;color:#c1d4e8}
button{
    width:100%;padding:14px;margin-top:12px;border:0;
    border-radius:9px;background:#0284c7;color:white;
    font-size:15px;font-weight:bold
}
button.secondary{background:#23415f}
.result{
    background:#071426;padding:14px;border-radius:9px;
    margin-top:14px;overflow-wrap:anywhere;line-height:1.8
}
.notice{
    background:#172e45;border:1px solid #315675;
    padding:14px;border-radius:10px
}
small{color:#a8bfd6}
a{color:#65c5ff}
</style>
</head>
<body>
<main>
<div class="card">
<h1>SCANTY TRACK</h1>
<h2>Device Recovery Location Sharing</h2>

<p>
You have received a link connected to a missing-device investigation.
Before continuing, please review what sharing your location information
means.
</p>

<div class="notice">
<strong>What may be shared:</strong>
<ul>
<li>An approximate network location, such as country, region and city,
using your IP address.</li>
<li>GPS latitude and longitude only if you separately allow your browser
to access your location.</li>
<li>The date and time the information is submitted.</li>
</ul>

<p>
The IP estimate is not exact GPS and may identify the network provider's
location rather than your actual location. The IP lookup provider receives
your IP address to calculate its estimate. SCANTY TRACK stores the
approximate location fields, not your raw IP address.
</p>

<p>
Your information is submitted to the SCANTY TRACK investigation record.
Do not continue unless you understand and agree.
</p>
</div>

<button id="agree" type="button" onclick="shareIP()">
I understand and agree to share an IP-based estimate
</button>

<button id="gps" class="secondary" type="button"
        onclick="shareGPS()" hidden>
Also share my GPS location
</button>

<div id="result" class="result" aria-live="polite">
No location information has been submitted.
</div>

<p><small>
GPS sharing is optional. You can close this page without sharing.
SCANTY TRACK does not override device or browser security settings.
</small></p>
</div>
</main>

<script>
const token = {{ token|tojson }};
const resultBox = document.getElementById("result");
const agreeButton = document.getElementById("agree");
const gpsButton = document.getElementById("gps");

async function shareIP() {
    agreeButton.disabled = true;
    resultBox.textContent = "Requesting approximate network location...";

    try {
        const response = await fetch("https://ipwho.is/", {
            cache: "no-store"
        });

        if (!response.ok) {
            throw new Error("Location provider unavailable.");
        }

        const data = await response.json();

        if (!data.success) {
            throw new Error("The provider could not estimate this network location.");
        }

        const connection = data.connection || {};

        const payload = {
            country: data.country || "",
            region: data.region || "",
            city: data.city || "",
            latitude: data.latitude,
            longitude: data.longitude,
            isp: connection.isp || ""
        };

        const saved = await fetch("/share/" + encodeURIComponent(token) + "/ip", {
            method: "POST",
            headers: {"Content-Type": "application/json"},
            body: JSON.stringify(payload)
        });

        const savedData = await saved.json();

        if (!saved.ok || !savedData.success) {
            throw new Error(savedData.error || "Could not save the estimate.");
        }

        resultBox.textContent =
            "Your approximate IP-based location was submitted.\\n" +
            "Country: " + (payload.country || "Unavailable") + "\\n" +
            "Region: " + (payload.region || "Unavailable") + "\\n" +
            "City: " + (payload.city || "Unavailable") + "\\n" +
            "This is a network estimate, not GPS.";

        gpsButton.hidden = false;

    } catch (error) {
        resultBox.textContent = error.message;
        agreeButton.disabled = false;
    }
}

async function shareGPS() {
    if (!navigator.geolocation) {
        resultBox.textContent = "GPS is not supported by this browser.";
        return;
    }

    gpsButton.disabled = true;
    resultBox.textContent = "Requesting browser GPS permission...";

    navigator.geolocation.getCurrentPosition(
        async function(position) {
            try {
                const response = await fetch(
                    "/share/" + encodeURIComponent(token) + "/gps",
                    {
                        method: "POST",
                        headers: {"Content-Type": "application/json"},
                        body: JSON.stringify({
                            latitude: position.coords.latitude,
                            longitude: position.coords.longitude,
                            accuracy: position.coords.accuracy
                        })
                    }
                );

                const data = await response.json();

                if (!response.ok || !data.success) {
                    throw new Error(data.error || "GPS submission failed.");
                }

                resultBox.textContent =
                    "GPS coordinates submitted.\\n" +
                    "Latitude: " + position.coords.latitude + "\\n" +
                    "Longitude: " + position.coords.longitude + "\\n" +
                    "Accuracy: approximately " +
                    Math.round(position.coords.accuracy) + " metres.";

            } catch (error) {
                resultBox.textContent = error.message;
                gpsButton.disabled = false;
            }
        },
        function(error) {
            resultBox.textContent =
                "GPS was not shared: " + error.message;
            gpsButton.disabled = false;
        },
        {
            enableHighAccuracy: true,
            timeout: 20000,
            maximumAge: 0
        }
    );
}
</script>
</body>
</html>
"""


@stolen_bp.route("/investigation", methods=["GET", "POST"])
def investigation():
    fields = {
        "contact": "",
        "phone": "",
        "brand": "",
        "model": "",
        "imei": "",
        "last_area": "",
        "last_seen": "",
        "details": ""
    }

    error = ""
    created = ""
    share_link = ""

    if request.method == "POST":
        verify_csrf()

        for key in fields:
            fields[key] = request.form.get(key, "").strip()

        if not any(fields[key] for key in (
            "phone", "brand", "model", "last_area", "details"
        )):
            error = "Enter at least one phone detail or incident description."

        elif fields["imei"] and not re.fullmatch(
            r"[0-9]{14,16}", fields["imei"]
        ):
            error = "IMEI must contain 14 to 16 digits, or leave it blank."

        else:
            created = "ST-" + secrets.token_hex(4).upper()

            create_case({
                "reference": created,
                **fields
            })

            fields = {
                key: "" for key in fields
            }

    cases = list_cases()

    shares = {
        item["reference"]: list_shares_for_case(item["reference"])
        for item in cases
    }

    return render_template_string(
        PAGE,
        csrf=csrf_token(),
        error=error,
        created=created,
        share_link=share_link,
        cases=cases,
        shares=shares,
        fields=fields,
        now=datetime.now(timezone.utc)
    )


@stolen_bp.route(
    "/investigation/<reference>/share",
    methods=["POST"]
)
def create_recovery_link(reference):
    verify_csrf()

    item = get_case(reference)

    if not item:
        abort(404, "Investigation case not found.")

    token = secrets.token_urlsafe(36)
    share_id = "SH-" + secrets.token_hex(8).upper()
    expires_at = datetime.now(timezone.utc) + timedelta(days=7)

    create_share(
        share_id,
        reference,
        token_hash(token),
        expires_at
    )

    cases = list_cases()

    shares = {
        case["reference"]: list_shares_for_case(case["reference"])
        for case in cases
    }

    return render_template_string(
        PAGE,
        csrf=csrf_token(),
        error="",
        created="",
        share_link=url_for(
            "stolen_investigation.public_share",
            token=token,
            _external=True
        ),
        cases=cases,
        shares=shares,
        fields={},
        now=datetime.now(timezone.utc)
    )


@stolen_bp.route("/share/<token>", methods=["GET"])
def public_share(token):
    share = load_valid_share(token)

    if not share:
        return "This recovery link is invalid, stopped or expired.", 404

    return render_template_string(
        SHARE_PAGE,
        token=token
    )


@stolen_bp.route("/share/<token>/ip", methods=["POST"])
def submit_ip_estimate(token):
    share = load_valid_share(token)

    if not share:
        return jsonify(
            success=False,
            error="This recovery link is invalid, stopped or expired."
        ), 404

    data = request.get_json(silent=True) or {}

    country = str(data.get("country", ""))[:100]
    region = str(data.get("region", ""))[:120]
    city = str(data.get("city", ""))[:120]
    isp = str(data.get("isp", ""))[:160]

    try:
        latitude = float(data["latitude"])
        longitude = float(data["longitude"])

        if not (-90 <= latitude <= 90):
            raise ValueError()

        if not (-180 <= longitude <= 180):
            raise ValueError()

    except (KeyError, TypeError, ValueError):
        return jsonify(
            success=False,
            error="The location provider returned invalid coordinates."
        ), 400

    saved = record_ip_estimate(
        share["share_id"],
        country,
        region,
        city,
        latitude,
        longitude,
        isp
    )

    if not saved:
        return jsonify(
            success=False,
            error="The recovery link is no longer active."
        ), 410

    return jsonify(success=True)


@stolen_bp.route("/share/<token>/gps", methods=["POST"])
def submit_gps_location(token):
    share = load_valid_share(token)

    if not share:
        return jsonify(
            success=False,
            error="This recovery link is invalid, stopped or expired."
        ), 404

    data = request.get_json(silent=True) or {}

    try:
        latitude = float(data["latitude"])
        longitude = float(data["longitude"])
        accuracy = float(data["accuracy"])

        if not (-90 <= latitude <= 90):
            raise ValueError()

        if not (-180 <= longitude <= 180):
            raise ValueError()

        if not (0 < accuracy <= 100000):
            raise ValueError()

    except (KeyError, TypeError, ValueError):
        return jsonify(
            success=False,
            error="Invalid GPS coordinates or accuracy."
        ), 400

    saved = update_share_location(
        share["share_id"],
        latitude,
        longitude,
        accuracy
    )

    if not saved:
        return jsonify(
            success=False,
            error="The recovery link is no longer active."
        ), 410

    return jsonify(success=True)


@stolen_bp.route("/share/<token>/stop", methods=["POST"])
def stop_public_share(token):
    share = load_valid_share(token)

    if not share:
        return jsonify(success=False), 404

    stop_share(share["share_id"])

    return jsonify(success=True)


@stolen_bp.route("/investigation/<reference>/download")
def download_case(reference):
    item = get_case(reference)

    if not item:
        return "Case not found.", 404

    lines = [
        "SCANTY TRACK — STOLEN PHONE INVESTIGATION",
        "Case reference: " + item["reference"],
        "Created: " + item["created_at"].strftime("%Y-%m-%d %H:%M UTC"),
        "",
        "Victim contact: " + (item["contact"] or "Not provided"),
        "Phone number: " + (item["phone"] or "Not provided"),
        "Brand: " + (item["brand"] or "Unknown"),
        "Model: " + (item["model"] or "Unknown"),
        "IMEI: " + (item["imei"] or "Not provided"),
        "Last known area: " + (item["last_area"] or "Not provided"),
        "Last seen: " + (item["last_seen"] or "Not provided"),
        "",
        "Incident description:",
        item["details"] or "Not provided",
        "",
        "This report records information supplied to SCANTY TRACK."
    ]

    data = io.BytesIO("\n".join(lines).encode("utf-8"))

    return send_file(
        data,
        mimetype="text/plain",
        as_attachment=True,
        download_name=reference.lower() + "-report.txt"
    )
