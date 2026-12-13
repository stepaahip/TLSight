"""Short issuer names for the main table (D53)."""

import pytest

from tlsight.web.dn import attributes, short_name


@pytest.mark.parametrize(
    ("dn", "short"),
    [
        ("CN=R11,O=Let's Encrypt,C=US", "Let's Encrypt R11"),
        ("CN=WR2,O=Google Trust Services,C=US", "Google Trust Services WR2"),
        (
            "CN=DigiCert Global G2 TLS RSA SHA256 2020 CA1,O=DigiCert Inc,C=US",
            "DigiCert Global G2 TLS RSA SHA256 2020 CA1",
        ),
        ("CN=a.test", "a.test"),  # self-signed
        ("O=Example Org,C=UA", "Example Org"),
        ("C=UA", "C=UA"),  # nothing better: the full DN
        (r"CN=Acme\, Inc. CA,O=Acme\, Inc.", "Acme, Inc. CA"),
        (r"CN=\D0\9A\D0\A6,O=Org", "Org КЦ"),
        ("", None),
        (None, None),
    ],
)
def test_short_name(dn, short):
    assert short_name(dn) == short


def test_attributes_take_the_first_value_and_multi_valued_rdns():
    assert attributes("CN=a+UID=1,OU=x,OU=y") == {"CN": "a", "UID": "1", "OU": "x"}
