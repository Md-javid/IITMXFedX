"""Unit tests for Secret & PII Redaction Middleware."""

import pytest

from src.security.redactor import SecretPIIRedactor


def test_masks_api_keys_jwt_and_connection_strings():
    redactor = SecretPIIRedactor()
    sample = (
        "openai=sk-proj-FAKE9876543210abcdefghijklmnopqrstuvwxyz1234 "
        "gcp=AIzaSyFAKE_TEST_KEY_0123456789abcdefghijk "
        "aws=AKIAIOSFODNN7EXAMPLE "
        "db=postgres://admin:S3cretPass!@10.0.1.5:5432/prod "
        "jwt=eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."
        "eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
    )
    res = redactor.redact_text(sample)

    assert "sk-proj-FAKE" not in res.redacted_text
    assert "AIzaSyFAKE" not in res.redacted_text
    assert "AKIAIOSFODNN7EXAMPLE" not in res.redacted_text
    assert "S3cretPass!" not in res.redacted_text
    assert "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c" not in res.redacted_text
    assert "[REDACTED:API_KEY]" in res.redacted_text
    assert "[REDACTED:CONN_STRING]" in res.redacted_text
    assert "[REDACTED:JWT]" in res.redacted_text
    assert res.total_redactions >= 5


def test_masks_personal_pii_while_preserving_gcp_service_accounts_and_loopback():
    redactor = SecretPIIRedactor()
    sample = (
        "User priya.sharma@customer-example.com (phone +1-415-555-0194, ssn 123-45-6789) "
        "connected from 203.0.113.44 via 127.0.0.1 using "
        "settlement-etl@fedex-smart-prod.iam.gserviceaccount.com"
    )
    res = redactor.redact_text(sample)

    assert "priya.sharma@customer-example.com" not in res.redacted_text
    assert "415-555-0194" not in res.redacted_text
    assert "123-45-6789" not in res.redacted_text
    assert "203.0.113.44" not in res.redacted_text
    assert "[REDACTED:EMAIL]" in res.redacted_text
    assert "[REDACTED:PHONE]" in res.redacted_text
    assert "[REDACTED:SSN]" in res.redacted_text
    assert "[REDACTED:IP_ADDR]" in res.redacted_text
    # Technical machine identity and loopback are preserved
    assert "settlement-etl@fedex-smart-prod.iam.gserviceaccount.com" in res.redacted_text
    assert "127.0.0.1" in res.redacted_text


def test_masks_private_key_block_and_high_entropy_secret_without_corrupting_uuid():
    redactor = SecretPIIRedactor()
    sample = (
        "req_id=550e8400-e29b-41d4-a716-446655440000 "
        "sha=e41b9c20f8a1d32211ab99887766554433221100 "
        "opaque=Qz9mK2xR7vP4nL8wT1jB6cF3hY5dN0sA "
        "-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA12345\n-----END RSA PRIVATE KEY-----"
    )
    res = redactor.redact_text(sample)

    assert "550e8400-e29b-41d4-a716-446655440000" in res.redacted_text
    assert "e41b9c20f8a1d32211ab99887766554433221100" in res.redacted_text
    assert "Qz9mK2xR7vP4nL8wT1jB6cF3hY5dN0sA" not in res.redacted_text
    assert "MIIEpAIBAAKCAQEA12345" not in res.redacted_text
    assert "[REDACTED:PRIVATE_KEY]" in res.redacted_text
    assert "[REDACTED:HIGH_ENTROPY_SECRET]" in res.redacted_text


def test_redact_structure_walks_nested_dicts_and_lists():
    redactor = SecretPIIRedactor()
    payload = {
        "user": {"email": "alice@example.org", "tokens": ["Bearer supersecrettoken12345"]},
        "safe_int": 42,
    }
    cleaned, count, cats = redactor.redact_structure(payload)
    assert cleaned["user"]["email"] == "[REDACTED:EMAIL]"
    assert "[REDACTED:BEARER_TOKEN]" in cleaned["user"]["tokens"][0]
    assert cleaned["safe_int"] == 42
    assert count >= 2
    assert "EMAIL" in cats


@pytest.mark.parametrize(
    "text",
    [
        "token=abcd1234efgh5678 refused", 'token: "abcd1234efgh5678"', "GET /x?token=abcd1234efgh5678&page=2", "secret=abcd1234", "session_id=9f8e7d6c5b4a3210",
        '{"token": "abcd1234efgh5678"}', "DB_PASSWORD=abcd1234efgh5678", '{\\"api_key\\": \\"abcd1234efgh5678\\"}', "https://user:abcd1234@host/path",
    ],
)
def test_masks_secrets_under_short_or_nested_names(text):
    masked = SecretPIIRedactor().redact_text(text).redacted_text
    assert "abcd1234" not in masked and "9f8e7d6c" not in masked


@pytest.mark.parametrize(
    "text",
    [
        "Unexpected token: identifier", "token=expired", "total_tokens=1500", "token: ${TOKEN}", "secret: carrier-db-v2", "secret: projects/lane-prod/secrets/carrier-db/versions/3",
        "commit 77c0de5a", "csrf token mismatch", "sig=SIGTERM",
    ],
)
def test_keeps_diagnostic_text_that_only_mentions_secrets(text):
    assert SecretPIIRedactor().redact_text(text).redacted_text == text


def test_a_repeated_secret_is_masked_everywhere_and_can_be_counted_once():
    line = "notify a.person@example.com from 203.0.113.44"
    seen: set[tuple[str, str]] = set()
    cleaned, occurrences, _ = SecretPIIRedactor().redact_structure({"entries": [line], "groups": [{"sample": line[:27]}]}, seen)
    assert "example.com" not in str(cleaned) and "203.0.113.44" not in str(cleaned)
    assert occurrences == 3
    assert sorted(category for category, _ in seen) == ["EMAIL", "IP_ADDR"]
    assert "example.com" not in str(seen)
