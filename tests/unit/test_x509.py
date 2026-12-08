from datetime import timedelta

import pytest
from cryptography.hazmat.primitives.asymmetric import ec, ed25519

from ssl_monitor.worker.x509 import MAX_DER_BYTES, CertificateParseError, parse_leaf
from tests.conftest import NOW


def test_rsa_self_signed(cert_factory, rsa_key):
    info = parse_leaf(cert_factory(key=rsa_key))

    assert info.subject == "O=Test Org,CN=example.test"
    assert info.issuer == info.subject
    assert info.self_issued is True
    assert info.serial_hex == "1A2B3C"
    assert info.san_dns == ("example.test", "www.example.test")
    assert info.san_ip == ()
    assert info.public_key.type == "RSA"
    assert info.public_key.bits == 2048
    assert info.public_key.curve is None
    assert info.signature_hash == "sha256"
    assert info.signature_algorithm_oid == "1.2.840.113549.1.1.11"
    assert len(info.fingerprint_sha256) == 64
    assert info.not_after_utc.tzinfo is not None


def test_ec_leaf_issued_by_ca(cert_factory, ca_key):
    leaf_key = ec.generate_private_key(ec.SECP256R1())
    info = parse_leaf(
        cert_factory(key=leaf_key, issuer_cn="Test CA", issuer_key=ca_key, san_ip=("192.0.2.1",))
    )

    assert info.self_issued is False
    assert info.issuer == "O=Test Org,CN=Test CA"
    assert info.public_key.type == "EC"
    assert info.public_key.bits == 256
    assert info.public_key.curve == "secp256r1"
    assert info.san_ip == ("192.0.2.1",)
    assert info.signature_algorithm_oid == "1.2.840.10045.4.3.2"  # ecdsa-with-SHA256


def test_ed25519_has_no_signature_hash(cert_factory):
    info = parse_leaf(cert_factory(key=ed25519.Ed25519PrivateKey.generate()))

    assert info.public_key.type == "Ed25519"
    assert info.signature_hash is None


def test_no_san_is_empty_not_none(cert_factory, rsa_key):
    info = parse_leaf(cert_factory(key=rsa_key, san_dns=()))

    assert info.san_dns == ()
    assert info.san_ip == ()


@pytest.mark.parametrize(
    ("not_after", "expected"),
    [
        (NOW + timedelta(days=30), 30),
        (NOW + timedelta(days=30, hours=-1), 29),
        (NOW + timedelta(hours=1), 0),
        (NOW - timedelta(hours=1), -1),
        (NOW - timedelta(days=5), -5),
    ],
)
def test_days_left(cert_factory, rsa_key, not_after, expected):
    info = parse_leaf(
        cert_factory(key=rsa_key, not_before=NOW - timedelta(days=400), not_after=not_after)
    )

    assert info.days_left(NOW) == expected


def test_days_left_requires_aware_datetime(cert_factory, rsa_key):
    info = parse_leaf(cert_factory(key=rsa_key))

    with pytest.raises(ValueError, match="timezone-aware"):
        info.days_left(NOW.replace(tzinfo=None))


@pytest.mark.parametrize(
    ("data", "message"),
    [
        (b"", "empty"),
        (b"not a certificate", "not a DER"),
        (b"\x30" * (MAX_DER_BYTES + 1), "larger than"),
    ],
)
def test_rejects_bad_input(data, message):
    with pytest.raises(CertificateParseError, match=message):
        parse_leaf(data)
