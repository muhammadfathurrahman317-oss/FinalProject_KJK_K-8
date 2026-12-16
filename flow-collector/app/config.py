import os


def _build_database_url() -> str:
    direct_url = os.getenv("DATABASE_URL")
    if direct_url:
        return direct_url

    user = os.getenv("POSTGRES_USER", "nfw")
    password = os.getenv("POSTGRES_PASSWORD", "nfw_secret_change_me")
    host = os.getenv("POSTGRES_HOST", "postgres")
    port = os.getenv("POSTGRES_PORT", "5432")
    db_name = os.getenv("POSTGRES_DB", "network_flow_watch")
    return f"postgresql://{user}:{password}@{host}:{port}/{db_name}"


DATABASE_URL = _build_database_url()

ZEEK_LOG_DIR = os.getenv("ZEEK_LOG_DIR", "/logs/zeek")
ZEEK_CONN_LOG = os.getenv("ZEEK_CONN_LOG", os.path.join(ZEEK_LOG_DIR, "conn.log"))
ZEEK_DNS_LOG = os.getenv("ZEEK_DNS_LOG", os.path.join(ZEEK_LOG_DIR, "dns.log"))

BATCH_SIZE = int(os.getenv("BATCH_SIZE", "50"))
FLUSH_INTERVAL_SEC = float(os.getenv("FLUSH_INTERVAL_SEC", "2.0"))
READ_FROM_BEGINNING = os.getenv("READ_FROM_BEGINNING", "true").lower() in ("1", "true", "yes")

ZONE_CIDRS = {
    "internet": ["10.10.0.0/24"],
    "dmz": ["10.20.0.0/24"],
    "data_zone": ["10.30.0.0/24"],
    "office_lan": ["10.40.0.0/24"],
    "mgmt_zone": ["10.50.0.0/24"],
}