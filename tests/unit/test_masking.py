import pytest

from ssl_monitor.common.masking import mask_secrets


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("password=hunter2", "password=***"),
        ("SMTP_PASSWORD=abc def", "SMTP_PASSWORD=*** def"),
        ('{"token": "t0k3n", "host": "x"}', '{"token": "***", "host": "x"}'),
        ("api_key: k-123; next", "api_key: ***; next"),
        ("Authorization=Bearer", "Authorization=***"),
        ("smtp://user:secret@mail.example.com:587", "smtp://user:***@mail.example.com:587"),
        ("host=example.com port=443", "host=example.com port=443"),
        ("days_left=30 keyword", "days_left=30 keyword"),
    ],
)
def test_mask_secrets(text, expected):
    assert mask_secrets(text) == expected
