import pytest
from pydantic import ValidationError

from app.core.config import Settings


@pytest.mark.parametrize(
    "settings_kwargs",
    [
        {},
        {"secret_key": "development-only-change-this-secret-key"},
        {"secret_key": "replace-with-a-long-random-secret-before-deployment"},
        {"secret_key": "too-short"},
    ],
)
def test_production_rejects_missing_or_unsafe_secret(settings_kwargs, monkeypatch):
    monkeypatch.delenv("SECRET_KEY", raising=False)
    with pytest.raises(ValidationError, match="SECRET_KEY must be a unique value") as error:
        Settings(environment="production", _env_file=None, **settings_kwargs)
    if "secret_key" in settings_kwargs:
        assert settings_kwargs["secret_key"] not in str(error.value)


def test_production_accepts_long_unique_secret():
    settings = Settings(
        environment="production",
        secret_key="this-is-a-test-secret-key-that-is-long-enough",
        _env_file=None,
    )

    assert settings.environment == "production"


def test_development_keeps_default_secret(monkeypatch):
    monkeypatch.delenv("SECRET_KEY", raising=False)
    settings = Settings(environment="development", _env_file=None)

    assert settings.secret_key.get_secret_value() == "development-only-change-this-secret-key"


def test_upload_limit_defaults_to_100_mb(monkeypatch):
    monkeypatch.delenv("MAX_UPLOAD_MB", raising=False)

    assert Settings(_env_file=None).max_upload_mb == 100


def test_upload_limit_can_be_configured_from_environment(monkeypatch):
    monkeypatch.setenv("MAX_UPLOAD_MB", "150")

    assert Settings(_env_file=None).max_upload_mb == 150
