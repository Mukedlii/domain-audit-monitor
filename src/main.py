"""Domain WHOIS/DNS + Email-Auth Audit (Apify Actor).

Audits each domain's RDAP registration data (registrar, expiry, status)
and DNS email authentication — SPF, DMARC and DKIM, parsed and
validated, with a 0-100 email-auth score. Snapshots live in a NAMED
key-value store; scheduled runs deliver only domains whose audit
changed (a DMARC policy dropped, a domain nearing expiry, an SPF record
broken), so agencies can watch client domains continuously.

Pricing (pay-per-event): "domain-audit" $0.0025 per domain audited,
"domain-change" $0.005 per delivered change row. Domains that cannot
be audited at all are never charged.
"""
import os
import sys

_HERE = os.path.dirname(os.path.abspath(__file__))
if _HERE not in sys.path:
    sys.path.insert(0, _HERE)

from apify import Actor  # noqa: E402

from domain_core import process_domains, state_key, normalise_domain  # noqa: E402

STORE_NAME = "domain-audit-state"


async def main() -> None:
    async with Actor:
        actor_input = await Actor.get_input() or {}

        opts = {
            "domains": actor_input.get("domains") or [],
            "onlyChanges": actor_input.get("onlyChanges", True),
            "dkimSelectors": actor_input.get("dkimSelectors") or [],
        }

        if not opts["domains"]:
            await Actor.fail(
                status_message="Nothing to audit: provide at least one "
                               "domain in 'domains'.")
            return

        # A NAMED store is essential: Apify gives every run a fresh
        # default KV store, so delta state would never carry over.
        store = await Actor.open_key_value_store(name=STORE_NAME)
        state_cache = {}
        pending_sets = {}

        for raw in opts["domains"]:
            key = state_key(normalise_domain(raw))
            if key not in state_cache:
                state_cache[key] = await store.get_value(key) or {}

        def state_get(key):
            return pending_sets.get(key, state_cache.get(key, {}))

        def state_set(key, value):
            pending_sets[key] = value

        run_id = os.environ.get("APIFY_ACTOR_RUN_ID", "local")
        rows, stats = process_domains(
            opts["domains"], opts, state_get, state_set, run_id,
            log=lambda m: Actor.log.info(m))

        for key, value in pending_sets.items():
            await store.set_value(key, value)

        for row in rows:
            await Actor.push_data(row)

        Actor.log.info(
            f"Done: domains audited={stats['domainsAudited']}, "
            f"failed={stats['domainsFailed']}, "
            f"changes delivered={stats['changesDelivered']}.")

        # Pay-per-event charging (best-effort).
        if stats["domainsAudited"]:
            try:
                await Actor.charge(event_name="domain-audit",
                                   count=stats["domainsAudited"])
                Actor.log.info(
                    f"Charged {stats['domainsAudited']} x "
                    f"'domain-audit' event.")
            except Exception as exc:  # noqa: BLE001
                Actor.log.warning(f"'domain-audit' charge skipped: {exc}")
        if stats["changesDelivered"]:
            try:
                await Actor.charge(event_name="domain-change",
                                   count=stats["changesDelivered"])
                Actor.log.info(
                    f"Charged {stats['changesDelivered']} x "
                    f"'domain-change' event.")
            except Exception as exc:  # noqa: BLE001
                Actor.log.warning(f"'domain-change' charge skipped: {exc}")
