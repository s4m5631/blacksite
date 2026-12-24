import pytest
from pydantic import ValidationError

from app.config import Settings


def test_production_requires_secret():
    with pytest.raises(ValidationError):
        Settings(env="production", secret_key="", _env_file=None)


@pytest.mark.parametrize("key", ["short", "change-me-in-production", "replace-with-output-of-openssl-rand-hex-32"])
def test_weak_secret_rejected(key):
    with pytest.raises(ValidationError):
        Settings(secret_key=key, _env_file=None)


def test_dev_generates_random_secret_when_unset():
    a, b = Settings(secret_key="", _env_file=None), Settings(secret_key="", _env_file=None)
    assert len(a.secret_key) >= 32 and a.secret_key != b.secret_key


def test_good_secret_accepted():
    assert Settings(secret_key="x" * 40, _env_file=None).secret_key == "x" * 40


def test_default_db_is_fixed_location_not_cwd():
    from app.config import _default_db_url
    assert ".blacksite" in _default_db_url() and _default_db_url().startswith("sqlite:////")
