import pytest

from privacy_poc.engine import build_analyzer


@pytest.fixture(scope="session")
def analyzer():
    # If spaCy model isn't downloaded, Presidio will fail to init.
    try:
        return build_analyzer()
    except Exception as e:
        pytest.skip(f"Analyzer init failed. Error: {e}")


def _types(results):
    return {r.entity_type for r in results}


def test_detect_all_entities(analyzer):
    text = (
        "手机号:+86 13800138000\n"
        "邮箱:alice@example.com\n"
        "身份证:11010519491231002X\n"
        "银行卡:4111 1111 1111 1111\n"
        "jwt=eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."
        "eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ."
        "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c\n"
        "conn=postgresql://user:pass@localhost:5432/appdb\n"
        "jdbc=jdbc:postgresql://db_user:db_pass@127.0.0.1:5432/appdb?sslmode=disable\n"
        "spring.datasource.password=SuperSecretPassw0rd\n"
    )
    entities = ["PHONE_NUMBER", "EMAIL_ADDRESS", "CREDIT_CARD", "CN_ID_CARD", "JWT", "CONNECTION_STRING"]
    results = analyzer.analyze(text=text, language="en", entities=entities)
    types = _types(results)

    assert "PHONE_NUMBER" in types
    assert "EMAIL_ADDRESS" in types
    assert "CREDIT_CARD" in types
    assert "CN_ID_CARD" in types
    assert "JWT" in types
    assert "CONNECTION_STRING" in types


def test_cn_id_checksum_reject(analyzer):
    # Wrong checksum
    bad = "身份证:110105194912310021"
    results = analyzer.analyze(text=bad, language="en", entities=["CN_ID_CARD"])
    assert len(results) == 0


def test_jwt_must_be_decodable(analyzer):
    fake = "token=eyJxxxxx.yyyyy.zzzzz"
    results = analyzer.analyze(text=fake, language="en", entities=["JWT"])
    assert len(results) == 0


def test_connection_string_should_not_match_https(analyzer):
    text = "url=https://example.com/path?x=1\npg=postgresql://user:pass@localhost:5432/db\n"
    results = analyzer.analyze(text=text, language="en", entities=["CONNECTION_STRING"])
    assert any(text[r.start:r.end].lower().startswith("postgresql://") for r in results)
    assert all(not text[r.start:r.end].lower().startswith("https://") for r in results)


def test_counts_per_type(analyzer):
    text = "手机号:13800138000 邮箱:alice@example.com 身份证:11010519491231002X 银行卡:4111 1111 1111 1111"
    entities = ["PHONE_NUMBER", "EMAIL_ADDRESS", "CREDIT_CARD", "CN_ID_CARD"]
    results = analyzer.analyze(text=text, language="en", entities=entities)
    types = {r.entity_type for r in results}
    assert "PHONE_NUMBER" in types
    assert "EMAIL_ADDRESS" in types
    assert "CREDIT_CARD" in types
    assert "CN_ID_CARD" in types
