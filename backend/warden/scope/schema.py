"""Structured scope file: the approved output of phase 1.

Shared contract between Member A (validator, firewall tests) and Member B
(AI extraction, review screen, firewall). Change it only with both agreeing.
"""
from __future__ import annotations

from datetime import datetime
from typing import Literal, get_args

from pydantic import BaseModel, Field

TestCategory = Literal[
    "recon", "web_vulns", "api_vulns", "access_control", "race", "llm_app",
    "dos", "social_engineering", "physical", "bruteforce",
]
TEST_CATEGORIES: tuple[str, ...] = get_args(TestCategory)
Intensity = Literal["safe", "intrusive", "destructive"]
INTENSITY_ORDER = {"safe": 0, "intrusive": 1, "destructive": 2}


class Account(BaseModel):
    role: str
    id: str


class InScope(BaseModel):
    # host patterns, port optional: "shopai.lab", "*.shopai.lab", "localhost:3000"
    domains: list[str] = Field(default_factory=list)
    # IPs or CIDR ranges: "10.0.0.5", "192.168.56.0/24"
    ips: list[str] = Field(default_factory=list)
    # path prefixes that must never be requested
    paths_excluded: list[str] = Field(default_factory=list)


class Scope(BaseModel):
    engagement: str
    valid_from: datetime
    valid_until: datetime
    time_windows: list[str] = Field(default_factory=list)
    in_scope: InScope
    out_of_scope: list[str] = Field(default_factory=list)
    allowed_tests: list[TestCategory] = Field(default_factory=list)
    forbidden_tests: list[TestCategory] = Field(default_factory=list)
    intensity: Intensity = "safe"
    rate_limit_rps: float = 5.0
    accounts: list[Account] = Field(default_factory=list)
    contacts: dict[str, str] = Field(default_factory=dict)
    data_retention_days: int | None = None
    document_hash: str | None = None
    approved_by: str | None = None
    approved_at: datetime | None = None

    def allows_test(self, category: str, intensity: str = "safe") -> bool:
        return (category in self.allowed_tests
                and category not in self.forbidden_tests
                and INTENSITY_ORDER[intensity] <= INTENSITY_ORDER[self.intensity])


def empty_scope_dict(engagement: str = "") -> dict:
    """Shape of a draft scope (every field present, possibly empty)."""
    return {
        "engagement": engagement, "valid_from": None, "valid_until": None, "time_windows": [],
        "in_scope": {"domains": [], "ips": [], "paths_excluded": []},
        "out_of_scope": [], "allowed_tests": [], "forbidden_tests": [],
        "intensity": "safe", "rate_limit_rps": 5.0, "accounts": [],
        "contacts": {"emergency": ""}, "data_retention_days": None,
    }
