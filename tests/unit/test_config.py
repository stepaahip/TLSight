import ipaddress

import pytest

from tlsight.common.config import (
    ConfigError,
    load_web_config,
    load_worker_config,
)


def test_worker_defaults():
    c = load_worker_config({})

    assert c.db_path == "/data/app.db"
    assert c.check_interval_seconds == 43200
    assert c.allowed_ports == (443, 8443)
    assert c.allowed_private_networks == ()
    assert c.alert_thresholds_days == (30, 14, 7, 1)
    assert c.smtp.tls == "starttls"
    assert c.smtp.enabled is False
    assert c.log.max_bytes == 10 * 1024 * 1024


def test_empty_values_count_as_unset():
    c = load_worker_config({"CHECK_INTERVAL_SECONDS": "", "SMTP_HOST": "  "})

    assert c.check_interval_seconds == 43200
    assert c.smtp.host is None


def test_worker_values():
    c = load_worker_config(
        {
            "CHECK_INTERVAL_SECONDS": "3600",
            "ALLOWED_PORTS": "8443, 443, 443",
            "ALLOWED_PRIVATE_NETWORKS": "10.29.0.0/16,10.28.0.0/16",
            "ALERT_THRESHOLDS_DAYS": "7,30,14",
            "RUN_ON_STARTUP": "false",
            "SMTP_HOST": "smtp.gmail.com",
            "SMTP_TLS": "SSL",
            "SMTP_PORT": "465",
            "SMTP_FROM": "monitor@example.com",
            "ALERT_TO": "a@example.com, b@example.com",
        }
    )

    assert c.check_interval_seconds == 3600
    assert c.allowed_ports == (443, 8443)
    assert c.allowed_private_networks == (
        ipaddress.ip_network("10.29.0.0/16"),
        ipaddress.ip_network("10.28.0.0/16"),
    )
    assert c.alert_thresholds_days == (30, 14, 7)
    assert c.run_on_startup is False
    assert c.smtp.tls == "ssl"
    assert c.smtp.enabled is True
    assert c.smtp.alert_to == ("a@example.com", "b@example.com")


@pytest.mark.parametrize(
    ("env", "message"),
    [
        ({"CHECK_INTERVAL_SECONDS": "abc"}, "CHECK_INTERVAL_SECONDS: not an integer"),
        ({"CHECK_INTERVAL_SECONDS": "10"}, "outside 60.."),
        ({"ALLOWED_PORTS": "443,70000"}, "port 70000 is outside"),
        ({"ALLOWED_PORTS": ","}, "at least one port"),
        ({"ALLOWED_PRIVATE_NETWORKS": "127.0.0.0/8"}, "loopback"),
        ({"ALLOWED_PRIVATE_NETWORKS": "169.254.0.0/16"}, "link-local"),
        ({"ALLOWED_PRIVATE_NETWORKS": "8.8.8.0/24"}, "not a private network"),
        ({"ALLOWED_PRIVATE_NETWORKS": "10.29.0.1/16"}, "not a network in CIDR form"),
        ({"SMTP_TLS": "tls"}, "SMTP_TLS: 'tls' is not one of"),
        ({"SMTP_TLS": "none"}, "SMTP_TLS: 'none' is not supported"),
        ({"SMTP_TLS": "NONE"}, "clear text"),
        ({"ALERT_TO": "not-an-email"}, "not an email address"),
        ({"RUN_ON_STARTUP": "maybe"}, "not a boolean"),
        ({"DB_PATH": "data/app.db"}, "must be an absolute path"),
        ({"ALERT_THRESHOLDS_DAYS": "30,0"}, "threshold 0 is outside"),
        ({"LOG_LEVEL": "TRACE"}, "LOG_LEVEL"),
        ({"ALLOWED_PRIVATE_NETWORKS": "192.168.0.0/16"}, "overlaps the Compose network"),
        (
            {"DOCKER_SUBNETS": "10.9.0.0/24", "ALLOWED_PRIVATE_NETWORKS": "10.0.0.0/8"},
            "10.0.0.0/8 overlaps the Compose network 10.9.0.0/24",
        ),
        ({"DOCKER_SUBNETS": "10.9.0.1/24"}, "DOCKER_SUBNETS: not a network"),
        ({"MAX_ENDPOINTS": "0"}, "MAX_ENDPOINTS"),
    ],
)
def test_worker_invalid(env, message):
    with pytest.raises(ConfigError, match=message):
        load_worker_config(env)


def test_docker_subnets_and_endpoint_limit():
    default = load_worker_config({})
    assert [str(n) for n in default.docker_subnets] == [
        "192.168.250.0/24",
        "192.168.251.0/24",
        "192.168.252.0/24",
    ]
    assert default.max_endpoints == 1000
    # D23: the owner's internal networks do not overlap the default Compose subnets (D44).
    owner = load_worker_config({"ALLOWED_PRIVATE_NETWORKS": "10.29.0.0/16,10.30.0.0/16"})
    assert len(owner.allowed_private_networks) == 2

    c = load_worker_config(
        {
            "DOCKER_SUBNETS": "10.9.0.0/24",
            "ALLOWED_PRIVATE_NETWORKS": "10.30.0.0/16, fd00::/8",
            "MAX_ENDPOINTS": "50",
        }
    )
    assert [str(n) for n in c.docker_subnets] == ["10.9.0.0/24"]
    assert c.max_endpoints == 50


def test_all_errors_reported_at_once():
    with pytest.raises(ConfigError) as info:
        load_worker_config({"CHECK_INTERVAL_SECONDS": "x", "ALLOWED_PORTS": "0"})

    assert "CHECK_INTERVAL_SECONDS" in str(info.value)
    assert "ALLOWED_PORTS" in str(info.value)


def test_startup_warnings():
    c = load_worker_config(
        {
            "ALLOWED_PRIVATE_NETWORKS": "10.29.0.0/16",
        }
    )

    warnings = c.startup_warnings()
    assert any("10.29.0.0/16" in w for w in warnings)


def test_email_alerts_switch():
    smtp = {
        "SMTP_HOST": "smtp.example.com",
        "SMTP_FROM": "a@example.com",
        "ALERT_TO": "b@example.com",
    }

    off_by_default = load_worker_config({})
    smtp_without_switch = load_worker_config(smtp)
    on = load_worker_config(smtp | {"EMAIL_ALERTS": "on"})
    paused = load_worker_config(smtp | {"EMAIL_ALERTS": "off"})

    assert not off_by_default.email_alerts
    assert off_by_default.email_alerts_state() == "off reason=EMAIL_ALERTS=off"
    assert load_worker_config({"EMAIL_ALERTS": "on"}).email_alerts_state() == (
        "off reason=SMTP_HOST_not_set"
    )
    assert not smtp_without_switch.email_alerts  # opt-in: off until switched on
    assert not any("SMTP" in w for w in off_by_default.startup_warnings())  # off is a choice
    assert on.email_alerts
    assert on.email_alerts_state() == "on"
    assert not paused.email_alerts
    assert paused.smtp.enabled
    assert paused.email_alerts_state() == "off reason=EMAIL_ALERTS=off"
    with pytest.raises(ConfigError, match="EMAIL_ALERTS"):
        load_worker_config(smtp | {"EMAIL_ALERTS": "yes"})


def test_login_without_a_password_keeps_email_off(tmp_path):
    """SMTP_USER needs the password file (roadmap D55); without it email is off, not on and
    failing at the first alert."""
    env = {
        "SMTP_HOST": "smtp.example.com",
        "SMTP_FROM": "a@example.com",
        "ALERT_TO": "b@example.com",
        "SMTP_USER": "a@example.com",
        "SMTP_PASSWORD_FILE": str(tmp_path / "smtp_password"),
        "EMAIL_ALERTS": "on",
    }

    missing = load_worker_config(env)
    (tmp_path / "smtp_password").write_text("  \n")
    empty = load_worker_config(env)
    (tmp_path / "smtp_password").write_text("pw\n")
    present = load_worker_config(env)
    without_login = load_worker_config({k: v for k, v in env.items() if k != "SMTP_USER"})

    for config in (missing, empty):
        assert not config.email_alerts
        assert config.email_alerts_state() == "off reason=SMTP_password_not_set"
    assert present.email_alerts
    assert present.smtp.password_set
    assert without_login.email_alerts  # no login, no password needed


@pytest.mark.parametrize(
    ("missing", "state"),
    [("SMTP_FROM", "off reason=SMTP_FROM_not_set"), ("ALERT_TO", "off reason=ALERT_TO_not_set")],
)
def test_smtp_host_without_sender_or_recipients_starts_with_email_off(missing, state):
    """They may be set on the Settings page (D52): a WARNING, not a startup error."""
    env = {
        "SMTP_HOST": "smtp.example.com",
        "SMTP_FROM": "a@example.com",
        "ALERT_TO": "b@x.com",
        "EMAIL_ALERTS": "on",
    }
    del env[missing]

    config = load_worker_config(env)

    assert config.email_alerts_state() == state
    assert any("SMTP_FROM or ALERT_TO is not" in w for w in config.startup_warnings())


def test_web_config():
    c = load_web_config({"TRUSTED_HOSTS": "Monitor.Example.com, 127.0.0.1"})

    assert c.trusted_hosts == ("monitor.example.com", "127.0.0.1")
    assert c.db_path == "/data/app.db"


def test_web_config_has_no_secret_settings():
    c = load_web_config({"SMTP_PASSWORD_FILE": "/run/secrets/smtp_password"})

    assert not any("smtp" in name for name in type(c).__dataclass_fields__)
