"""Sprint 2 'Done when': sessions stay alive during a 30-minute scan.

    python lab/session_soak.py --minutes 30 --every 60

Logs in every scope account on each lab target (credentials from lab/credentials.local.yaml),
then for N minutes calls each target's login check endpoint (Juice Shop /rest/user/whoami,
VAmPI /me) once per interval, as every account, through the ScopedClient. Prints one line per
round and a summary: requests OK / failed and re-logins per account. Exit code 1 on any failure.
"""
from __future__ import annotations

import argparse
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "backend"))

from warden.auth.sessions import SessionManager, load_credentials  # noqa: E402
from warden.core.http import ScopedClient  # noqa: E402
from warden.scope.guard import ScopeGuard  # noqa: E402

TARGETS = ["http://localhost:3000", "http://localhost:5002"]
ACCOUNTS = [{"role": "user", "id": "alice"}, {"role": "user", "id": "bob"}, {"role": "admin", "id": "admin1"}]


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--minutes", type=float, default=30)
    ap.add_argument("--every", type=float, default=60, help="seconds between rounds")
    args = ap.parse_args()
    now = datetime.now(timezone.utc)
    scope = {"valid_from": (now - timedelta(hours=1)).isoformat(),
             "valid_until": (now + timedelta(minutes=args.minutes + 60)).isoformat(), "time_windows": [],
             "in_scope": {"domains": ["localhost:3000", "localhost:5002"], "ips": [], "paths_excluded": []},
             "out_of_scope": {"domains": [], "ips": []}, "accounts": ACCOUNTS, "intensity": "safe",
             "rate_limit_rps": 10}
    http = ScopedClient(ScopeGuard(scope))
    creds = load_credentials()
    sessions = []
    for base in TARGETS:
        mgr = SessionManager(scope, http, base, creds)
        ok = [s for s in mgr.login_all() if s.account]
        for e in mgr.errors:
            print("LOGIN ERROR", base, e)
        sessions += ok
    if not sessions:
        print("no session")
        return 1
    stats = {f"{s.base_url} {s.account}": {"ok": 0, "fail": 0} for s in sessions}
    start = time.time()
    rnd = 0
    while time.time() - start < args.minutes * 60:
        rnd += 1
        line = []
        for s in sessions:
            key = f"{s.base_url} {s.account}"
            try:
                r = s.get(s.base_url + s.check["url"], plugin="soak")
                good = r.status_code < 400 and (not s.check.get("expect_contains")
                                                or s.check["expect_contains"] in r.text)
            except Exception as exc:                          # network error = failure, keep going
                good, r = False, None
                print("ERROR", key, type(exc).__name__, str(exc)[:100])
            stats[key]["ok" if good else "fail"] += 1
            line.append(f"{s.account}@{s.base_url[-4:]}={'ok' if good else r.status_code if r else 'ERR'}"
                        f"/L{s.logins}")
        print(f"{time.strftime('%H:%M:%S')} round {rnd:>3} ({(time.time() - start) / 60:5.1f} min) "
              + " ".join(line), flush=True)
        time.sleep(max(0.0, args.every - (time.time() - start) % args.every))
    print("\nSUMMARY after %.1f minutes, %d rounds" % ((time.time() - start) / 60, rnd))
    failed = 0
    for s in sessions:
        st = stats[f"{s.base_url} {s.account}"]
        failed += st["fail"]
        print(f"  {s.base_url:24} {s.account:7} ok={st['ok']:>3} fail={st['fail']} logins={s.logins}")
    print("RESULT:", "PASS - sessions stayed alive" if not failed else f"FAIL - {failed} failed checks")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
