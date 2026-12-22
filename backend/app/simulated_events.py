"""Simulated security events for development and demos.

Every event in this file is SIMULATED. IP addresses come from the RFC 5737
documentation ranges (203.0.113.0/24 and 198.51.100.0/24), so they can never
be real hosts.
"""

SIMULATED_EVENTS: list[dict] = [
    {
        "timestamp": "2026-12-21T10:00:01Z",
        "event_type": "port_scan",
        "source": "network-monitor",
        "source_ip": "203.0.113.45",
        "asset": "web-server-01",
        "detail": {"ports_scanned": 1024, "note": "Simulated scan."},
    },
    {
        "timestamp": "2026-12-21T10:00:10Z",
        "event_type": "auth_failure",
        "source": "system-monitor",
        "source_ip": "203.0.113.45",
        "user": "admin",
        "asset": "ssh-gateway",
        "detail": {"reason": "invalid password"},
    },
    {
        "timestamp": "2026-12-21T10:00:14Z",
        "event_type": "auth_failure",
        "source": "system-monitor",
        "source_ip": "203.0.113.45",
        "user": "admin",
        "asset": "ssh-gateway",
        "detail": {"reason": "invalid password"},
    },
    {
        "timestamp": "2026-12-21T10:00:19Z",
        "event_type": "auth_failure",
        "source": "system-monitor",
        "source_ip": "203.0.113.45",
        "user": "root",
        "asset": "ssh-gateway",
        "detail": {"reason": "invalid password"},
    },
    {
        "timestamp": "2026-12-21T10:00:25Z",
        "event_type": "auth_failure",
        "source": "system-monitor",
        "source_ip": "203.0.113.45",
        "user": "admin",
        "asset": "ssh-gateway",
        "detail": {"reason": "invalid password"},
    },
    {
        "timestamp": "2026-12-21T10:00:40Z",
        "event_type": "normal_login_success",
        "source": "system-monitor",
        "source_ip": "198.51.100.22",
        "user": "ops_user",
        "asset": "web-server-01",
        "detail": {"note": "Routine login. Simulated."},
    },
    {
        "timestamp": "2026-12-21T10:02:00Z",
        "event_type": "decoy_login_attempt",
        "source": "honeypot-admin-portal",
        "source_ip": "203.0.113.45",
        "user": "admin",
        "asset": "decoy-admin-portal",
        "detail": {"is_decoy": True, "password_used": "synthetic-only"},
    },
    {
        "timestamp": "2026-12-21T10:02:04Z",
        "event_type": "decoy_login_success",
        "source": "honeypot-admin-portal",
        "source_ip": "203.0.113.45",
        "user": "admin",
        "asset": "decoy-admin-portal",
        "detail": {
            "is_decoy": True,
            "synthetic_credential": True,
            "note": "Synthetic credential accepted by decoy. No real system involved.",
        },
    },
    {
        "timestamp": "2026-12-21T10:03:00Z",
        "event_type": "decoy_data_access",
        "source": "honeypot-decoy-db",
        "source_ip": "203.0.113.45",
        "user": "admin",
        "asset": "decoy-db",
        "detail": {
            "is_decoy": True,
            "query": "SELECT * FROM synthetic_customers",
            "rows_returned": 25,
        },
    },
    {
        "timestamp": "2026-12-21T10:04:00Z",
        "event_type": "sql_injection_attempt",
        "source": "web-monitor",
        "source_ip": "203.0.113.45",
        "asset": "web-server-01",
        "detail": {"path": "/login", "payload_sample": "' OR '1'='1", "blocked_by_waf": True},
    },
]

# Benign control fixture (AC-02): routine lab maintenance — should remain Low severity, no alert.
BENIGN_CONTROL_EVENTS: list[dict] = [
    {
        "timestamp": "2026-12-21T11:00:00Z",
        "event_type": "normal_login_success",
        "source": "system-monitor",
        "source_ip": "198.51.100.10",
        "user": "lab_operator",
        "asset": "ssh-gateway",
        "detail": {"note": "Benign control login. Routine check."},
    },
    {
        "timestamp": "2026-12-21T11:01:12Z",
        "event_type": "health_check",
        "source": "system-monitor",
        "source_ip": "198.51.100.10",
        "user": "lab_operator",
        "asset": "web-server-01",
        "detail": {"status": "ok", "note": "Benign control fixture."},
    },
]
