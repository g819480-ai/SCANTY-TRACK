
import os
import psycopg
from psycopg.rows import dict_row


def database_url():
    value = os.environ.get("DATABASE_URL", "").strip()
    if not value:
        raise RuntimeError("DATABASE_URL is not configured.")
    if value.startswith("postgres://"):
        value = "postgresql://" + value[len("postgres://"):]
    return value


def connect():
    return psycopg.connect(
        database_url(),
        row_factory=dict_row,
        connect_timeout=10
    )


def init_db():
    statements = [
        """
        CREATE TABLE IF NOT EXISTS investigation_cases (
            reference TEXT PRIMARY KEY,
            created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
            contact TEXT NOT NULL DEFAULT '',
            phone TEXT NOT NULL DEFAULT '',
            brand TEXT NOT NULL DEFAULT '',
            model TEXT NOT NULL DEFAULT '',
            imei TEXT NOT NULL DEFAULT '',
            last_area TEXT NOT NULL DEFAULT '',
            last_seen TEXT NOT NULL DEFAULT '',
            details TEXT NOT NULL DEFAULT ''
        )
        """,
        """
        CREATE TABLE IF NOT EXISTS location_shares (
            share_id TEXT PRIMARY KEY,
            case_reference TEXT NOT NULL
                REFERENCES investigation_cases(reference)
                ON DELETE CASCADE,
            token_hash TEXT NOT NULL UNIQUE,
            created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
            expires_at TIMESTAMPTZ NOT NULL,
            stopped_at TIMESTAMPTZ,
            consented_at TIMESTAMPTZ,
            latitude DOUBLE PRECISION,
            longitude DOUBLE PRECISION,
            accuracy DOUBLE PRECISION,
            location_updated_at TIMESTAMPTZ
        )
        """,
        """
        CREATE INDEX IF NOT EXISTS location_shares_case_idx
        ON location_shares(case_reference)
        """,
        """
        CREATE INDEX IF NOT EXISTS location_shares_expiry_idx
        ON location_shares(expires_at)
        """
    ]

    with connect() as conn:
        with conn.cursor() as cur:
            for statement in statements:
                cur.execute(statement)


def create_case(item):
    with connect() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO investigation_cases
                (reference, contact, phone, brand, model, imei,
                 last_area, last_seen, details)
                VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s)
                """,
                (
                    item["reference"], item["contact"],
                    item["phone"], item["brand"], item["model"],
                    item["imei"], item["last_area"],
                    item["last_seen"], item["details"]
                )
            )


def list_cases():
    with connect() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT * FROM investigation_cases
                ORDER BY created_at DESC
                """
            )
            rows = cur.fetchall()

    for row in rows:
        row["created"] = row["created_at"].strftime(
            "%Y-%m-%d %H:%M UTC"
        )

    return rows


def get_case(reference):
    with connect() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT * FROM investigation_cases
                WHERE reference = %s
                """,
                (reference,)
            )
            return cur.fetchone()


def create_share(share_id, case_reference, token_hash, expires_at):
    with connect() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO location_shares
                (share_id, case_reference, token_hash, expires_at)
                VALUES (%s,%s,%s,%s)
                """,
                (share_id, case_reference, token_hash, expires_at)
            )


def get_share_by_token_hash(token_hash):
    with connect() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT * FROM location_shares
                WHERE token_hash = %s
                """,
                (token_hash,)
            )
            return cur.fetchone()


def get_share(share_id):
    with connect() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT * FROM location_shares
                WHERE share_id = %s
                """,
                (share_id,)
            )
            return cur.fetchone()


def update_share_location(share_id, latitude, longitude, accuracy):
    with connect() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                UPDATE location_shares
                SET consented_at = COALESCE(consented_at, NOW()),
                    latitude = %s,
                    longitude = %s,
                    accuracy = %s,
                    location_updated_at = NOW()
                WHERE share_id = %s
                  AND stopped_at IS NULL
                  AND expires_at > NOW()
                """,
                (latitude, longitude, accuracy, share_id)
            )
            return cur.rowcount == 1


def stop_share(share_id):
    with connect() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                UPDATE location_shares
                SET stopped_at = NOW(),
                    latitude = NULL,
                    longitude = NULL,
                    accuracy = NULL,
                    location_updated_at = NULL
                WHERE share_id = %s
                  AND stopped_at IS NULL
                """,
                (share_id,)
            )
