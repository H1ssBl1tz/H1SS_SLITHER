import base64

from slither.secrets.parse import split_user_pass


def test_docker_auth_base64_decode():
    tok = base64.b64encode(b"admin:s3cr3tPass").decode()
    assert split_user_pass("docker-registry-auth", tok) == ("admin", "s3cr3tPass")


def test_url_credentials_split():
    assert split_user_pass("db-connection-uri", "postgres://appuser:s3cr3tP4ss@") == (
        "appuser",
        "s3cr3tP4ss",
    )
    assert split_user_pass("url-basic-auth", "https://bob:hunter2@host") == ("bob", "hunter2")


def test_no_credentials():
    assert split_user_pass("aws-access-key-id", "AKIAIOSFODNN7EXAMPLE") == (None, None)
