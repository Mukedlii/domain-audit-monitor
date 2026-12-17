"""Local smoke test for domain_core (no Apify runtime needed).

Pass 1 on real domains must deliver baseline 'new' rows with scores;
pass 2 with the same state must deliver 0 changes.
"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "src"))

from domain_core import process_domains  # noqa: E402


def main():
    state = {}

    def state_get(key):
        return state.get(key, {})

    def state_set(key, value):
        state[key] = value

    opts = {"onlyChanges": True, "dkimSelectors": []}
    domains = ["google.com", "github.com", "example.com"]

    rows1, stats1 = process_domains(domains, opts, state_get, state_set,
                                    "local-1", print)
    print("pass1 stats:", stats1)
    assert stats1["domainsAudited"] == 3, stats1
    assert stats1["changesDelivered"] == 3, stats1
    for r in rows1:
        print("sample:", {k: r[k] for k in
                          ("domain", "registrar", "emailAuthScore",
                           "dmarcPolicy", "daysToExpiry")})
        assert r["emailAuthScore"] is not None

    rows2, stats2 = process_domains(domains, opts, state_get, state_set,
                                    "local-2", print)
    print("pass2 stats:", stats2)
    assert stats2["changesDelivered"] == 0, \
        f"delta pass must deliver 0, got {stats2['changesDelivered']}"
    print("OK: baseline + delta(0) verified.")


if __name__ == "__main__":
    main()
