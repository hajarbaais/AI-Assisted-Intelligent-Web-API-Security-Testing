"""Importing this package registers every plugin.

Member A adds recon / web / api plugins in the sub-packages and imports them here.
"""
from warden.plugins import recon  # noqa: F401
