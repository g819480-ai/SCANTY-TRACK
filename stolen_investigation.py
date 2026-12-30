
import io
import re
import secrets
import hmac
from datetime import datetime, timezone

from flask import (
    Blueprint,
    request,
    session,
    redirect,
    url_for,
    render_template_string,
    abort,
    send_file
)

stolen_bp = Blueprint("stolen_investigation", __name__)


PAGE = """
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">

<title>Stolen Phone Investigation | SCANTY TRACK</title>

<style>
:root {
    --bg: #061426;
    --panel: rgba(17, 39, 65, .88);
    --panel2: #102b49;
    --border: rgba(105, 169, 220, .19);
    --blue: #20a9f5;
    --blue2: #087cc4;
    --text: #edf6ff;
    --muted: #91abc5;
    --green: #39d6a1;
    --red: #ff7777;
}

* {
    box-sizing: border-box;
}

body {
    margin: 0;
    min-height: 100vh;
    padding: 22px 15px 45px;
    color: var(--text);
    background:
        radial-gradient(ellipse at 15% 0%, #123a60 0%, transparent 42%),
        radial-gradient(ellipse at 100% 30%, #102c4d 0%, transparent 40%),
        var(--bg);
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Arial, sans-serif;
}

a {
    color: #65c5ff;
    text-decoration: none;
}

a:hover {
    color: white;
}

.container {
    width: 100%;
    max-width: 850px;
    margin: auto;
}

.nav {
    display: flex;
    justify-content: space-between;
    align-items: center;
    flex-wrap: wrap;
    gap: 14px;
    margin-bottom: 28px;
}

.brand {
    font-size: 20px;
    font-weight: 850;
    letter-spacing: 1.2px;
}

.brand span {
    color: var(--blue);
}

.navlinks {
    display: flex;
    flex-wrap: wrap;
    gap: 17px;
    font-size: 13px;
}

.hero {
    margin-bottom: 23px;
}

.eyebrow {
    color: var(--blue);
    font-size: 11px;
    font-weight: 800;
    letter-spacing: 2px;
    text-transform: uppercase;
}

.hero h1 {
    margin: 9px 0;
    font-size: clamp(25px, 5vw, 36px);
    letter-spacing: -.8px;
}

.hero p {
    color: var(--muted);
    line-height: 1.65;
    font-size: 14px;
    max-width: 620px;
}

.card {
    background: linear-gradient(
        145deg,
        rgba(21, 48, 78, .96),
        rgba(10, 28, 49, .96)
    );
    border: 1px solid var(--border);
    border-radius: 19px;
    padding: 22px;
    margin-bottom: 20px;
    box-shadow: 0 15px 45px rgba(0, 0, 0, .17);
}

.card-heading {
    display: flex;
    justify-content: space-between;
    align-items: center;
    gap: 12px;
    margin-bottom: 8px;
}

.card h2 {
    font-size: 18px;
    margin: 0;
}

.optional {
    font-size: 10px;
    color: var(--green);
    border: 1px solid rgba(57, 214, 161, .3);
    background: rgba(57, 214, 161, .08);
    padding: 6px 9px;
    border-radius: 20px;
    white-space: nowrap;
}

.description {
    color: var(--muted);
    font-size: 13px;
    line-height: 1.6;
    margin: 8px 0 20px;
}

.fields {
    display: grid;
    grid-template-columns: 1fr 1fr;
    gap: 17px;
}

.field {
    min-width: 0;
}

.field.full {
    grid-column: 1 / -1;
}

label {
    display: block;
    color: #dcecff;
    font-size: 12px;
    font-weight: 700;
    margin-bottom: 8px;
}

input, textarea {
    display: block;
    width: 100%;
    border: 1px solid rgba(133, 176, 215, .19);
    border-radius: 10px;
    background: rgba(3, 17, 32, .65);
    color: white;
    padding: 13px 14px;
    font-size: 14px;
    outline: none;
    font-family: inherit;
    transition: border .2s, box-shadow .2s;
}

input:focus, textarea:focus {
    border-color: var(--blue);
    box-shadow: 0 0 0 3px rgba(32, 169, 245, .12);
}

input::placeholder, textarea::placeholder {
    color: #718ba5;
}

input[type="datetime-local"] {
    color-scheme: dark;
}

textarea {
    resize: vertical;
    min-height: 125px;
    line-height: 1.6;
}

.hint {
    color: var(--muted);
    font-size: 11px;
    margin-top: 7px;
    line-height: 1.5;
}

.submit {
    width: 100%;
    border: 0;
    border-radius: 11px;
    padding: 15px;
    margin-top: 21px;
    background: linear-gradient(100deg, #087fc8, #20a9f5);
    color: white;
    font-size: 14px;
    font-weight: 800;
    cursor: pointer;
    box-shadow: 0 8px 22px rgba(0, 133, 220, .19);
}

.submit:active {
    transform: scale(.99);
}

.notice {
    border: 1px solid rgba(32, 169, 245, .2);
    background: rgba(32, 169, 245, .07);
    color: #b9ddfa;
    padding: 13px;
    border-radius: 11px;
    font-size: 12px;
    line-height: 1.6;
    margin-top: 18px;
}

.error {
    border: 1px solid rgba(255, 119, 119, .35);
    background: rgba(255, 119, 119, .08);
    color: #ffb0b0;
    padding: 13px;
    border-radius: 10px;
    margin-bottom: 15px;
    font-size: 13px;
}

.success {
    border: 1px solid rgba(57, 214, 161, .3);
    background: rgba(57, 214, 161, .08);
    padding: 17px;
    border-radius: 13px;
    margin-bottom: 18px;
}

.success strong {
    color: var(--green);
    font-size: 15px;
}

.reference {
    font-size: 23px;
    font-weight: 850;
    letter-spacing: 1.5px;
    margin: 9px 0;
    overflow-wrap: anywhere;
}

.download {
    display: inline-block;
    margin-top: 12px;
    background: rgba(32, 169, 245, .15);
    border: 1px solid rgba(32, 169, 245, .28);
    padding: 10px 13px;
    border-radius: 9px;
    font-size: 12px;
    font-weight: 700;
}

.section-title {
    margin: 28px 0 14px;
    font-size: 17px;
}

.case {
    background: rgba(5, 20, 37, .65);
    border: 1px solid var(--border);
    border-radius: 13px;
    padding: 16px;
    margin-top: 12px;
}

.case-top {
    display: flex;
    justify-content: space-between;
    gap: 10px;
    flex-wrap: wrap;
}

.case-ref {
    font-weight: 800;
    color: #6bc9ff;
}

.case-date {
    font-size: 11px;
    color: var(--muted);
}

.case-details {
    color: #c3d6e9;
    font-size: 12px;
    line-height: 1.7;
    margin-top: 10px;
}

.empty {
    border: 1px dashed rgba(133, 176, 215, .25);
    color: var(--muted);
    text-align: center;
    padding: 25px 12px;
    border-radius: 13px;
    font-size: 13px;
}

.footer {
    text-align: center;
    color: #718ba5;
    font-size: 11px;
    line-height: 1.7;
    margin-top: 30px;
}

@media(max-width: 560px) {
    body {
        padding: 17px 13px 35px;
    }

    .nav {
        align-items: flex-start;
        flex-direction: column;
    }

    .navlinks {
        gap: 14px;
    }

    .card {
        padding: 17px;
        border-radius: 15px;
    }

    .fields {
        grid-template-columns: 1fr;
        gap: 15px;
    }

    .field.full {
        grid-column: auto;
    }

    .hero h1 {
        font-size: 27px;
    }
}
</style>
</head>

<body>
<div class="container">

<header class="nav">
    <div class="brand">SCANTY <span>TRACK</span></div>

    <nav class="navlinks">
        <a href="/">Dashboard</a>
        <a href="/reports">Reports</a>
        <a href="/logout">Sign out</a>
    </nav>
</header>

<section class="hero">
    <div class="eyebrow">Investigation module 08</div>
    <h1>Stolen Phone Investigation</h1>
    <p>
        Create a recovery case, organize available information and
        prepare an investigation report. You can start even when the
        IMEI is unavailable.
    </p>
</section>

<section class="card">

    <div class="card-heading">
        <h2>New investigation case</h2>
        <span class="optional">IMEI OPTIONAL</span>
    </div>

    <p class="description">
        Enter the information currently available. You can leave
        unknown details blank and update your investigation records later.
    </p>

    {% if error %}
    <div class="error">{{ error }}</div>
    {% endif %}

    {% if created %}
    <div class="success">
        <strong>Investigation case created</strong>
        <div class="reference">{{ created }}</div>
        <div class="hint">Keep this reference number for your records.</div>
        <a class="download"
           href="{{ url_for('stolen_investigation.download_case', reference=created) }}">
           Download case report
        </a>
    </div>
    {% endif %}

    <form method="POST">
        <input type="hidden" name="csrf" value="{{ csrf }}">

        <div class="fields">

            <div class="field">
                <label for="contact">Victim contact number</label>
                <input id="contact" name="contact" type="tel"
                       maxlength="30" placeholder="+233..."
                       value="{{ fields.contact }}">
            </div>

            <div class="field">
                <label for="phone">Number used in missing phone</label>
                <input id="phone" name="phone" type="tel"
                       maxlength="30" placeholder="+233..."
                       value="{{ fields.phone }}">
            </div>

            <div class="field">
                <label for="brand">Phone brand</label>
                <input id="brand" name="brand" maxlength="60"
                       placeholder="Samsung, Apple, Tecno..."
                       value="{{ fields.brand }}">
            </div>

            <div class="field">
                <label for="model">Phone model</label>
                <input id="model" name="model" maxlength="80"
                       placeholder="e.g. Samsung Galaxy A15"
                       value="{{ fields.model }}">
            </div>

            <div class="field full">
                <label for="imei">IMEI number</label>
                <input id="imei" name="imei" inputmode="numeric"
                       maxlength="16" placeholder="Enter IMEI if available"
                       value="{{ fields.imei }}">
                <div class="hint">
                    Don't know the IMEI? Leave this field empty and continue.
                </div>
            </div>

            <div class="field">
                <label for="last_area">Last known area</label>
                <input id="last_area" name="last_area" maxlength="120"
                       placeholder="Town, neighbourhood or landmark"
                       value="{{ fields.last_area }}">
            </div>

            <div class="field">
                <label for="last_seen">When was it last seen?</label>
                <input id="last_seen" name="last_seen"
                       type="datetime-local"
                       value="{{ fields.last_seen }}">
            </div>

            <div class="field full">
                <label for="details">Incident description and evidence</label>
                <textarea id="details" name="details" maxlength="2000"
                          placeholder="Describe what happened, where the phone went missing, and any available evidence.">{{ fields.details }}</textarea>
                <div class="hint">
                    Maximum 2,000 characters. Avoid including passwords
                    or account recovery codes.
                </div>
            </div>

        </div>

        <button class="submit" type="submit">
            Create Investigation Case →
        </button>
    </form>

    <div class="notice">
        <strong>Important:</strong> This form records information supplied
        by the investigator. It does not independently locate a phone,
        verify ownership or identify a suspect. Contact the mobile operator
        and appropriate authorities for lawful network-level assistance.
    </div>

</section>

<section>
    <h2 class="section-title">Recent investigation cases</h2>

    {% for item in cases %}
    <div class="case">
        <div class="case-top">
            <span class="case-ref">{{ item.reference }}</span>
            <span class="case-date">{{ item.created }}</span>
        </div>

        <div class="case-details">
            <strong>{{ item.brand or "Unknown brand" }}
            {{ item.model or "" }}</strong><br>
            Last known area: {{ item.last_area or "Not provided" }}<br>
            IMEI: {{ "Provided" if item.imei else "Not provided" }}
        </div>

        <a class="download"
           href="{{ url_for('stolen_investigation.download_case', reference=item.reference) }}">
           Download report
        </a>
    </div>
    {% else %}
    <div class="empty">
        No investigation cases yet.<br>
        Your newly created cases will appear here.
    </div>
    {% endfor %}
</section>

<footer class="footer">
    SCANTY TRACK · Digital Investigation Platform<br>
    Protect evidence. Record facts. Support lawful recovery.
</footer>

</div>
</body>
</html>
"""


def case_csrf():
    if "csrf" not in session:
        session["csrf"] = secrets.token_hex(24)
    return session["csrf"]


def verify_csrf():
    if not hmac.compare_digest(
        str(request.form.get("csrf", "")),
        str(session.get("csrf", ""))
    ):
        abort(400, "Invalid form submission. Reload and try again.")


@stolen_bp.before_request
def require_dashboard_login():
    if not session.get("authenticated"):
        return redirect(url_for("login"))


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
    cases = session.get("stolen_cases", [])

    if request.method == "POST":
        verify_csrf()

        for key in fields:
            fields[key] = request.form.get(key, "").strip()

        if not any(fields[k] for k in (
            "phone", "brand", "model", "last_area", "details"
        )):
            error = (
                "Enter at least one phone detail or incident description."
            )

        elif fields["imei"] and not re.fullmatch(
            r"[0-9]{14,16}", fields["imei"]
        ):
            error = "IMEI must contain 14 to 16 digits, or leave it blank."

        else:
            reference = "ST-" + secrets.token_hex(4).upper()

            item = {
                "reference": reference,
                "created": datetime.now(timezone.utc).strftime(
                    "%Y-%m-%d %H:%M UTC"
                ),
                **fields
            }

            cases = (cases + [item])[-5:]
            session["stolen_cases"] = cases
            created = reference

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

    return render_template_string(
        PAGE,
        csrf=case_csrf(),
        error=error,
        created=created,
        cases=cases,
        fields=fields
    )


@stolen_bp.route("/investigation/<reference>/download")
def download_case(reference):
    cases = session.get("stolen_cases", [])

    item = next(
        (
            case for case in cases
            if case.get("reference") == reference
        ),
        None
    )

    if not item:
        return "Case not found in this browser session.", 404

    lines = [
        "SCANTY TRACK — STOLEN PHONE INVESTIGATION",
        "Case reference: " + item["reference"],
        "Created: " + item["created"],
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
        "This report contains information supplied by the person",
        "opening the case. It does not independently verify the claims.",
        "Share relevant evidence with the appropriate authorities."
    ]

    data = io.BytesIO("\n".join(lines).encode("utf-8"))

    return send_file(
        data,
        mimetype="text/plain",
        as_attachment=True,
        download_name=reference.lower() + "-report.txt"
    )
