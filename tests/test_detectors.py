from slither.detectors import entropy, generic, keyword, pattern, structure
from slither.detectors.loader import load_default

RULES = load_default()


def _kinds(signals):
    return {s.kind for s in signals}


def test_keyword_detects_field_name():
    sig = keyword.detect("DEBUG password used", RULES)
    assert any(s.rule_id == "kw-password" for s in sig)


def test_pattern_detects_aws_and_pem_and_db_and_jwt():
    aws = pattern.detect("AKIAIOSFODNN7EXAMPLE", RULES)
    assert any(s.rule_id == "aws-access-key-id" for s in aws)
    assert any(
        s.rule_id == "pem-private-key"
        for s in pattern.detect("-----BEGIN RSA PRIVATE KEY-----", RULES)
    )
    assert any(
        s.rule_id == "db-connection-uri"
        for s in pattern.detect("postgres://u:p@host:5432/db", RULES)
    )
    assert any(
        s.rule_id == "jwt"
        for s in pattern.detect("eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkw.abcdef", RULES)
    )


def test_structure_requires_populated_value():
    assert structure.detect("password=supersecret", RULES)
    # a log message, not an assignment
    assert not structure.detect("authentication failed for user bob", RULES)
    # keyword without a separator/value
    assert not structure.detect("password reset email sent", RULES)
    # placeholder value
    assert not structure.detect("password=changeme", RULES)
    # empty value
    assert not structure.detect("password=", RULES)


def test_structure_rejects_non_credible_values():
    # trivial numeric, paths, field-word values and status fragments are noise
    assert not structure.detect("password=123", RULES)
    assert not structure.detect("passwd: /home/h1ss", RULES)
    assert not structure.detect("pwd=/usr/share/wordlists", RULES)
    assert not structure.detect("password=credentials", RULES)
    assert not structure.detect("password=invalid", RULES)


def test_entropy_only_reinforces_and_skips_low_entropy():
    high = entropy.detect("token wJalrXUtnFEMI7K7MDENGbPxRfiCYEXAMPLEKEY", RULES)
    assert high and all(s.reinforcement for s in high)
    # a short low-entropy word yields nothing
    assert not entropy.detect("hello world", RULES)


def test_pattern_detects_github_and_slack_and_google():
    assert any(
        s.rule_id == "github-token"
        for s in pattern.detect("ghp_0123456789abcdefghijABCDEFGHIJ012345", RULES)
    )
    assert any(s.rule_id == "slack-token" for s in pattern.detect("xoxb-123456789012-abcd", RULES))
    assert any(
        s.rule_id == "google-api-key"
        for s in pattern.detect("AIzaSyA1234567890123456789012345678901b", RULES)
    )


def test_pattern_detects_unix_crypt_hash():
    shadow = "svc:$6$Xa1bQ2cd$k5n8Jd3Hq0mZ2pR7sT1vW4xY6zA9bC0dE2fG4hI6jK8lM0nO2pQ4rS6tU:19876:0:7"
    sigs = pattern.detect(shadow, RULES)
    assert any(s.rule_id == "unix-crypt-hash" for s in sigs)
    bcrypt = "hash=$2b$12$R9h.cIPz0gi.URNNX3kh2OPST9.PgBkqquzi.Ss7KIUgO2t0jWMUW"
    assert any(s.rule_id == "unix-crypt-hash" for s in pattern.detect(bcrypt, RULES))


def test_pattern_detects_command_line_credentials():
    assert any(
        s.rule_id == "sshpass-password"
        for s in pattern.detect("sshpass -p 'Sup3rSecret!' ssh u@h", RULES)
    )
    assert any(
        s.rule_id == "cli-password-flag"
        for s in pattern.detect("app --password=Hunter2xyz", RULES)
    )
    assert any(
        s.rule_id == "mysql-password-flag"
        for s in pattern.detect("mysqldump -uroot -pR00tPass1 db", RULES)
    )


def test_pattern_detects_cloud_providers():
    azure = "AccountKey=YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXowMTIzNDU2Nzg5QUJDREVGRw=="
    assert any(s.rule_id == "azure-storage-key" for s in pattern.detect(azure, RULES))
    assert any(
        s.rule_id == "twilio-api-key"
        for s in pattern.detect("SKf0e1d2c3b4a5968778695a4b3c2d1e0f", RULES)
    )
    sg = "SG.aaaaaaaaaaaaaaaaaaaaaa.bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
    assert any(s.rule_id == "sendgrid-key" for s in pattern.detect(sg, RULES))


def test_generic_assignment_and_entropy_assignment():
    assert generic.detect("db_token: aVeryLongRandomValue1234567", RULES)
    # non-secretish name but very high-entropy value still surfaces
    assert generic.detect("x = kJ8s0Lm3Qp7Zb2Vn5Xc9Rt1Yw4Ad6Fg", RULES)
    # ordinary field, short low-entropy value: nothing
    assert not generic.detect("username: john", RULES)
