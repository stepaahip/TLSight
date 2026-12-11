"""Phase 5: presented and verified chains, trust status, details, storage, retention.

A local CA (root → intermediate → leaf) is generated per test module; the local TLS server
sends leaf + intermediate. The checker's connections are redirected to 127.0.0.1.
"""

import json
from datetime import UTC, datetime, timedelta

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa

from ssl_monitor.common.clock import to_iso
from ssl_monitor.common.config import WorkerConfig
from ssl_monitor.common.db import connect_ro, connect_rw
from ssl_monitor.worker import store
from ssl_monitor.worker.checker import Timeouts, run_check
from ssl_monitor.worker.migrate import migrate
from ssl_monitor.worker.service import Worker
from ssl_monitor.worker.targets import TargetPolicy
from ssl_monitor.worker.x509 import (
    CertificateParseError,
    chain_certs,
    details,
    parse_ca_upload,
    pkcs7,
)
from tests.conftest import make_cert
from tests.tls_server import LocalServer, write_cert_and_key
from tests.unit.test_checker import PUBLIC, public_resolver, redirect
from tests.unit.test_service import SMTP, FakeSender

FAST = Timeouts(connect=1, handshake=1)
NOW = datetime.now(UTC)


def pem(der):
    return x509.load_der_x509_certificate(der).public_bytes(serialization.Encoding.PEM)


@pytest.fixture(scope="module")
def pki(tmp_path_factory):
    root_key = ec.generate_private_key(ec.SECP256R1())
    inter_key = ec.generate_private_key(ec.SECP256R1())
    leaf_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    root = make_cert(cn="Test Root", key=root_key, ca=True, san_dns=(), serial=1)
    inter = make_cert(
        cn="Test Intermediate",
        key=inter_key,
        issuer_cn="Test Root",
        issuer_key=root_key,
        ca=True,
        san_dns=(),
        serial=2,
    )

    def leaf(**kwargs):
        return make_cert(
            cn="example.test",
            key=leaf_key,
            issuer_cn="Test Intermediate",
            issuer_key=inter_key,
            not_before=kwargs.pop("not_before", NOW - timedelta(days=1)),
            not_after=kwargs.pop("not_after", NOW + timedelta(days=60)),
            aia=("http://ca.test/inter.cer", "http://ocsp.test"),
            serial=3,
            **kwargs,
        )

    directory = tmp_path_factory.mktemp("pki")
    (directory / "root.pem").write_bytes(pem(root))
    (directory / "leaf.key").write_bytes(
        leaf_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    return {"root": root, "inter": inter, "leaf": leaf, "dir": directory}


def serve(pki, chain):
    path = pki["dir"] / f"chain-{len(chain)}-{hash(chain)}.pem"
    path.write_bytes(b"".join(pem(der) for der in chain))
    return LocalServer("tls", str(path), str(pki["dir"] / "leaf.key"))


def check(monkeypatch, server, host="example.test", cafile=None):
    redirect(monkeypatch, server.port)
    return run_check(host, 443, None, TargetPolicy(), FAST, resolver=public_resolver, cafile=cafile)


def test_trusted_chain(monkeypatch, pki):
    leaf = pki["leaf"]()
    with serve(pki, (leaf, pki["inter"])) as server:
        result = check(monkeypatch, server, cafile=str(pki["dir"] / "root.pem"))

    assert result.ok is True
    assert (result.trust.status, result.trust.reason) == ("trusted", None)
    presented = [c.subject for c in result.presented_chain]
    verified = [c.subject for c in result.trust.verified_chain]
    assert presented == ["O=Test Org,CN=example.test", "O=Test Org,CN=Test Intermediate"]
    assert verified == [*presented, "O=Test Org,CN=Test Root"]
    assert result.connected_ip == PUBLIC


def test_hostname_mismatch(monkeypatch, pki):
    with serve(pki, (pki["leaf"](), pki["inter"])) as server:
        result = check(monkeypatch, server, host="other.test", cafile=str(pki["dir"] / "root.pem"))

    assert result.ok is True  # the certificate was read
    assert result.trust.status == "hostname_mismatch"
    assert "other.test" in result.trust.reason
    assert result.trust.verified_chain == ()


def test_missing_intermediate_is_untrusted(monkeypatch, pki):
    with serve(pki, (pki["leaf"](),)) as server:
        result = check(monkeypatch, server, cafile=str(pki["dir"] / "root.pem"))

    assert result.trust.status == "untrusted"
    assert "local issuer" in result.trust.reason
    assert len(result.presented_chain) == 1


def test_expired_is_untrusted(monkeypatch, pki):
    leaf = pki["leaf"](not_before=NOW - timedelta(days=400), not_after=NOW - timedelta(days=2))
    with serve(pki, (leaf, pki["inter"])) as server:
        result = check(monkeypatch, server, cafile=str(pki["dir"] / "root.pem"))

    assert result.ok is True
    assert result.trust.status == "untrusted"
    assert "expired" in result.trust.reason


def test_unknown_root_with_system_store(monkeypatch, pki):
    with serve(pki, (pki["leaf"](), pki["inter"])) as server:
        result = check(monkeypatch, server)  # system CA store does not know the test root

    assert result.trust.status == "untrusted"


def test_verifying_handshake_failure_is_error(monkeypatch, pki):
    """The reading handshake works, the verifying one cannot connect: status error."""
    from ssl_monitor.worker import checker

    with serve(pki, (pki["leaf"](), pki["inter"])) as server:
        redirect(monkeypatch, server.port)
        calls = []
        real = checker._connect

        def second_fails(address, port, timeout):
            calls.append(address)
            if len(calls) == 2:
                raise ConnectionRefusedError
            return real(address, port, timeout)

        monkeypatch.setattr(checker, "_connect", second_fails)
        result = run_check(
            "example.test", 443, None, TargetPolicy(), FAST, resolver=public_resolver
        )

    assert result.ok is True
    assert result.trust.status == "error"
    assert result.trust.reason.startswith("Connection refused")


def test_details(pki):
    leaf = pki["leaf"]()
    presented = chain_certs((leaf, pki["inter"]))

    info = details(leaf, presented, ())

    assert info["version"] == "v3"
    assert (info["serial_hex"], info["serial_decimal"]) == ("3", "3")
    assert info["public_key"] == {"type": "RSA", "bits": 2048, "curve": None}
    assert info["signature_algorithm_name"] == "ecdsa-with-SHA256"
    assert info["signature_hash"] == "sha256"
    assert info["aia_ca_issuers"] == ["http://ca.test/inter.cer"]
    assert info["ocsp_urls"] == ["http://ocsp.test"]
    assert info["san_ip"] == []
    assert [c["subject"] for c in info["presented_chain"]] == [
        "O=Test Org,CN=example.test",
        "O=Test Org,CN=Test Intermediate",
    ]
    assert info["verified_chain"] == []
    assert len(info["presented_chain"][0]["fingerprint_sha256"]) == 64


def test_pkcs7_contains_the_chain(pki):
    from cryptography.hazmat.primitives.serialization import pkcs7 as p7

    chain = chain_certs((pki["leaf"](), pki["inter"]))

    certs = p7.load_der_pkcs7_certificates(pkcs7(chain))

    # PKCS#7 holds a SET of certificates: the order is not kept.
    assert sorted(c.subject.rfc4514_string() for c in certs) == sorted(c.subject for c in chain)


# -- storage and retention ------------------------------------------------------------------


@pytest.fixture
def db(tmp_path):
    path = str(tmp_path / "app.db")
    migrate(path)
    with connect_rw(path) as conn:
        conn.execute(
            "INSERT INTO endpoints (host, port, created_at, updated_at)"
            " VALUES ('example.test', 443, 'x', 'x')"
        )
    return path


def trusted_result(monkeypatch, pki):
    with serve(pki, (pki["leaf"](), pki["inter"])) as server:
        return check(monkeypatch, server, cafile=str(pki["dir"] / "root.pem"))


def count(conn, table):
    return conn.execute(f"SELECT count(*) FROM {table}").fetchone()[0]  # noqa: S608 - test-only constant table names


def test_checks_store_trust_details_and_deduplicated_chains(monkeypatch, pki, db):
    result = trusted_result(monkeypatch, pki)

    with connect_rw(db) as conn:
        first = store.insert_check(conn, 1, "2026-12-11T00:00:00Z", "manual", result)
        store.insert_check(conn, 1, "2026-12-11T12:00:00Z", "scheduled", result)

    with connect_ro(db) as conn:
        row = conn.execute(
            "SELECT trust_status, details_json FROM checks WHERE id = ?", (first,)
        ).fetchone()
        assert row["trust_status"] == "trusted"
        info = json.loads(row["details_json"])
        assert info["trust"] == {"status": "trusted", "reason": None, "custom_ca": False}
        assert len(info["verified_chain"]) == 3
        assert count(conn, "certificates") == 3  # leaf, intermediate, root: stored once
        assert count(conn, "chain_bundles") == 2  # presented and verified chain
        assert count(conn, "check_chains") == 4
        assert count(conn, "check_certificates") == 2 * (2 + 3)
        kinds = conn.execute(
            "SELECT kind, position, c.subject FROM check_certificates cc"
            " JOIN certificates c USING (fingerprint_sha256)"
            " WHERE check_id = ? ORDER BY kind, position",
            (first,),
        ).fetchall()
        assert [tuple(k)[:2] for k in kinds] == [
            ("presented", 0),
            ("presented", 1),
            ("verified", 0),
            ("verified", 1),
            ("verified", 2),
        ]


def test_failed_check_stores_no_details(db):
    from ssl_monitor.worker.checker import CheckResult

    with connect_rw(db) as conn:
        check_id = store.insert_check(
            conn, 1, "2026-12-11T00:00:00Z", "manual", CheckResult(False, "refused", None, 3)
        )
        row = conn.execute(
            "SELECT trust_status, details_json FROM checks WHERE id = ?", (check_id,)
        ).fetchone()
    assert tuple(row) == (None, None)


def test_retention_keeps_latest_and_removes_unused_certificates(monkeypatch, pki, db):
    result = trusted_result(monkeypatch, pki)
    old = to_iso(datetime.now(UTC) - timedelta(days=400))
    with connect_rw(db) as conn:
        store.insert_check(conn, 1, old, "scheduled", result)
        store.insert_check(conn, 1, old, "scheduled", result)  # latest, though old
        conn.execute(
            "INSERT INTO endpoints (host, port, created_at, updated_at)"
            " VALUES ('b.test', 443, 'x', 'x')"
        )
    worker = Worker(WorkerConfig(db_path=db, smtp=SMTP), check=None, send=FakeSender())

    assert worker.delete_old_checks() == 1

    with connect_ro(db) as conn:
        assert count(conn, "checks") == 1
        assert count(conn, "certificates") == 3  # still used by the remaining check
        conn.close()
    with connect_rw(db) as conn:
        conn.execute("DELETE FROM endpoints WHERE id = 1")
        store.delete_checks_before(conn, to_iso(datetime.now(UTC)))
        assert count(conn, "certificates") == 0
        assert count(conn, "chain_bundles") == 0


# -- custom CA per endpoint (D47) -----------------------------------------------------------


def test_custom_ca_only(monkeypatch, pki):
    leaf = pki["leaf"]()
    with serve(pki, (leaf, pki["inter"])) as server:
        redirect(monkeypatch, server.port)
        trusted = run_check(
            "example.test",
            443,
            None,
            TargetPolicy(),
            FAST,
            resolver=public_resolver,
            cadata=pki["root"],
        )
        other_root = make_cert(
            cn="Other Root", key=ec.generate_private_key(ec.SECP256R1()), ca=True, san_dns=()
        )
        untrusted = run_check(
            "example.test",
            443,
            None,
            TargetPolicy(),
            FAST,
            resolver=public_resolver,
            cadata=other_root,
        )

    assert (trusted.trust.status, trusted.trust.custom_ca) == ("trusted", True)
    assert trusted.trust.verified_chain[-1].subject == "O=Test Org,CN=Test Root"
    assert (untrusted.trust.status, untrusted.trust.custom_ca) == ("untrusted", True)


def test_self_signed_server_certificate_as_custom_ca(monkeypatch, tmp_path):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    der = make_cert(cn="example.test", key=key, not_before=NOW - timedelta(days=1))
    cert_file, key_file = write_cert_and_key(tmp_path, der, key)
    with LocalServer("tls", cert_file, key_file) as server:
        redirect(monkeypatch, server.port)
        result = run_check(
            "example.test", 443, None, TargetPolicy(), FAST, resolver=public_resolver, cadata=der
        )

    assert (result.trust.status, result.trust.custom_ca) == ("trusted", True)


def test_parse_ca_upload(pki):
    bundle = pem(pki["root"]) + b"\n" + pem(pki["inter"])

    assert [c.subject for c in parse_ca_upload(bundle)] == [
        "O=Test Org,CN=Test Root",
        "O=Test Org,CN=Test Intermediate",
    ]
    assert len(parse_ca_upload(pki["root"])) == 1  # DER


@pytest.mark.parametrize(
    ("data", "reason"),
    [
        (b"", "empty"),
        (b"garbage", "not a DER X.509 certificate"),
        (b"-----BEGIN CERTIFICATE-----\nnope\n-----END CERTIFICATE-----\n", "no valid certificate"),
    ],
)
def test_parse_ca_upload_rejects(data, reason):
    with pytest.raises(CertificateParseError, match=reason):
        parse_ca_upload(data)


def test_parse_ca_upload_rejects_leaf_and_too_many(pki):
    with pytest.raises(CertificateParseError, match="neither a CA certificate nor self-signed"):
        parse_ca_upload(pki["leaf"]())
    with pytest.raises(CertificateParseError, match="at most 5"):
        parse_ca_upload(pem(pki["root"]) * 6)


def test_parse_ca_upload_keeps_der_bytes_that_look_like_whitespace():
    """A DER certificate may end in 0x20/0x0a/...: it must not be stripped."""
    key = ec.generate_private_key(ec.SECP256R1())
    for serial in range(1, 400):
        der = make_cert(cn="CA", key=key, ca=True, san_dns=(), serial=serial)
        if der[-1:].isspace():
            break
    else:
        pytest.skip("no certificate ending in a whitespace byte was generated")
    [item] = parse_ca_upload(der)
    assert item.der == der
