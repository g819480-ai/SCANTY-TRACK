
import io
import re
import secrets
import hmac
from datetime import datetime, timezone

from flask import (
    Blueprint, request, session, redirect, url_for,
    render_template_string, abort, send_file
)

stolen_bp = Blueprint("stolen_investigation", __name__)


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
    content = """
    <p>Open a stolen-phone investigation. IMEI is optional.</p>

    <form method="POST">
      <input type="hidden" name="csrf" value="{{ csrf }}">

      <label>Victim contact number</label>
      <input name="contact" type="tel" maxlength="30">

      <label>Phone number used in the missing phone</label>
      <input name="phone" type="tel" maxlength="30">

      <label>Phone brand</label>
      <input name="brand" maxlength="60" placeholder="Samsung, Apple, Tecno">

      <label>Phone model</label>
      <input name="model" maxlength="80">

      <label>IMEI (optional)</label>
      <input name="imei" inputmode="numeric" maxlength="16">

      <label>Last known area</label>
      <input name="last_area" maxlength="120"
             placeholder="Town, neighbourhood or landmark">

      <label>When was it last seen?</label>
      <input name="last_seen" type="datetime-local">

      <label>What happened?</label>
      <textarea name="details" maxlength="2000" rows="5"
        style="width:100%;padding:12px;margin-top:12px;border-radius:9px"
        placeholder="Describe the incident and available evidence."></textarea>

      <button type="submit">Create Investigation Case</button>
    </form>

    {% if error %}
      <div class="result">{{ error }}</div>
    {% endif %}

    {% if created %}
      <div class="result">
        <b>Case created: {{ created }}</b>
        <p>Save this reference number.</p>
        <a href="/investigation/{{ created }}/download">
          Download case report
        </a>
      </div>
    {% endif %}

    <h3>Recent cases</h3>

    {% for item in cases %}
      <div class="result">
        <b>{{ item.reference }}</b> — {{ item.created }}
        <br>{{ item.brand or "Unknown brand" }}
        {{ item.model or "" }}
        <br>IMEI: {{ "Provided" if item.imei else "Not provided" }}
        <br>
        <a href="/investigation/{{ item.reference }}/download">
          Download report
        </a>
      </div>
    {% else %}
      <p>No cases created in this session.</p>
    {% endfor %}

    <p class="muted">
      Cases are temporarily stored in the browser session in this prototype.
      They are not permanent records. A report does not independently verify
      ownership, location or a suspect's identity.
    </p>
    """

    error = ""
    created = ""
    cases = session.get("stolen_cases", [])

    if request.method == "POST":
        verify_csrf()

        fields = {
            "contact": request.form.get("contact", "").strip(),
            "phone": request.form.get("phone", "").strip(),
            "brand": request.form.get("brand", "").strip(),
            "model": request.form.get("model", "").strip(),
            "imei": request.form.get("imei", "").strip(),
            "last_area": request.form.get("last_area", "").strip(),
            "last_seen": request.form.get("last_seen", "").strip(),
            "details": request.form.get("details", "").strip()
        }

        if not any(fields[k] for k in (
            "phone", "brand", "model", "last_area", "details"
        )):
            error = "Enter at least one phone detail or incident description."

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

    template = """
    <h1>SCANTY TRACK</h1>
    <p>
      <a href="/">Dashboard</a> |
      <a href="/reports">Reports</a> |
      <a href="/logout">Sign out</a>
    </p>
    <div class="card">
      <h2>08 — Stolen Phone Investigation</h2>
      """ + content + """
    </div>
    """

    return render_template_string(
        template,
        csrf=case_csrf(),
        error=error,
        created=created,
        cases=cases
    )


@stolen_bp.route("/investigation/<reference>/download")
def download_case(reference):
    cases = session.get("stolen_cases", [])

    item = next(
        (case for case in cases if case.get("reference") == reference),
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
