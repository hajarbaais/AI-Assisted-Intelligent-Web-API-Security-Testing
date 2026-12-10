"""Web vulnerability plugins (Member A, Sprint 3+). Import order = run order."""
from warden.plugins.web import xss   # noqa: F401
from warden.plugins.web import sqli  # noqa: F401
