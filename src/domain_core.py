"""Core logic for the Domain WHOIS/DNS + Email-Auth Audit Actor.

For each domain: RDAP registration data (registrar, creation, expiry,
status) plus DNS records via Google Public DNS-over-HTTPS (MX, NS, TXT,
CAA), with parsed and validated SPF, DMARC and DKIM, and a 0-100
email-auth score. Snapshots live in a named key-value store; scheduled
runs deliver only domains whose audit changed. No API keys, no proxies.
"""
import hashlib
import json
import re
import time
from datetime import datetime, timezone

import requests

UA = {"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                    "AppleWebKit/537.36 (KHTML, like Gecko) "
                    "Chrome/131.0 Safari/537.36"}
DOH = "https://dns.google/resolve"
DEFAULT_SELECTORS = ["default", "google", "selector1", "selector2",
                     "k1", "mail", "dkim"]


def now_iso():
    return datetime.now(timezone.utc).isoformat()


def normalise_domain(raw):
    s = (raw or "").strip().lower()
    s = re.sub(r"^https?://", "", s)
    s = s.split("/")[0].split(":")[0]
    return s.lstrip(".")


def state_key(domain):
    return "dom_" + hashlib.sha256(domain.encode()).hexdigest()[:24]


def doh_query(name, rtype, session):
    for attempt in range(2):
        try:
            r = session.get(DOH, params={"name": name, "type": rtype},
                            headers=UA, timeout=20)
            if r.status_code != 200:
                return None
            return r.json() or {}
        except requests.RequestException:
            if attempt == 1:
                return None
            time.sleep(1.5)
    return None


def txt_records(name, session):
    data = doh_query(name, "TXT", session)
    out = []
    if data:
        for ans in data.get("Answer") or []:
            txt = (ans.get("data") or "").strip()
            txt = txt.replace('" "', "").strip('"')
            out.append(txt)
    return out


def simple_records(name, rtype, session):
    data = doh_query(name, rtype, session)
    out = []
    if data:
        for ans in data.get("Answer") or []:
            out.append((ans.get("data") or "").strip().rstrip("."))
    return out


def fetch_rdap(domain, session):
    last_exc = None
    for attempt in range(3):
        try:
            r = session.get(f"https://rdap.org/domain/{domain}",
                            headers=UA, timeout=25)
            if r.status_code != 200:
                return None, f"RDAP HTTP {r.status_code}"
            return r.json() or {}, None
        except requests.RequestException as exc:
            last_exc = exc
            time.sleep(2 * (attempt + 1))
    return None, f"RDAP failed: {last_exc}"


def parse_rdap(data):
    info = {"registrar": None, "createdAt": None, "expiresAt": None,
            "updatedAt": None, "status": [], "nameservers": []}
    if not data:
        return info
    info["status"] = data.get("status") or []
    for ns in data.get("nameservers") or []:
        if ns.get("ldhName"):
            info["nameservers"].append(ns["ldhName"].lower())
    for ev in data.get("events") or []:
        action = ev.get("eventAction")
        date = ev.get("eventDate")
        if action == "registration":
            info["createdAt"] = date
        elif action == "expiration":
            info["expiresAt"] = date
        elif action == "last changed":
            info["updatedAt"] = date
    for ent in data.get("entities") or []:
        if "registrar" in (ent.get("roles") or []):
            vcard = ent.get("vcardArray") or []
            try:
                for item in vcard[1]:
                    if item[0] == "fn":
                        info["registrar"] = item[3]
            except (IndexError, TypeError):
                pass
    return info


def parse_spf(txts):
    spf = [t for t in txts if t.lower().startswith("v=spf1")]
    result = {"record": spf[0] if spf else None, "recordCount": len(spf),
              "allMechanism": None, "includes": [], "lookupCount": 0,
              "issues": []}
    if not spf:
        result["issues"].append("no SPF record")
        return result
    if len(spf) > 1:
        result["issues"].append("multiple SPF records (invalid per RFC 7208)")
    rec = spf[0]
    tokens = rec.split()
    lookups = 0
    for tok in tokens[1:]:
        base = tok.lstrip("+-~?")
        if base == "all":
            result["allMechanism"] = tok
        elif base.startswith("include:"):
            result["includes"].append(base[len("include:"):])
            lookups += 1
        elif base.split(":")[0].split("/")[0] in ("a", "mx", "ptr", "exists",
                                                  "redirect"):
            lookups += 1
    result["lookupCount"] = lookups
    if result["allMechanism"] and result["allMechanism"].startswith("+"):
        result["issues"].append("SPF ends with +all (anyone may send)")
    if result["allMechanism"] is None:
        result["issues"].append("SPF has no 'all' mechanism")
    if lookups > 10:
        result["issues"].append(f"SPF lookup count {lookups} exceeds the 10-lookup limit")
    return result


def parse_dmarc(txts):
    dm = [t for t in txts if t.lower().startswith("v=dmarc1")]
    result = {"record": dm[0] if dm else None, "policy": None,
              "issues": []}
    if not dm:
        result["issues"].append("no DMARC record")
        return result
    m = re.search(r"(?:^|;)\s*p\s*=\s*([a-z]+)", dm[0], re.I)
    if m:
        result["policy"] = m.group(1).lower()
    if result["policy"] == "none":
        result["issues"].append("DMARC policy is p=none (monitor only, no enforcement)")
    if "rua=" not in dm[0]:
        result["issues"].append("DMARC has no rua= reporting address")
    return result


def audit_domain(domain, selectors, session):
    """Return (audit dict, error). error is set only when nothing worked."""
    rdap_data, rdap_error = fetch_rdap(domain, session)
    reg = parse_rdap(rdap_data)

    mx = simple_records(domain, "MX", session)
    ns = simple_records(domain, "NS", session)
    caa = simple_records(domain, "CAA", session)
    txts = txt_records(domain, session)
    spf = parse_spf(txts)
    dmarc = parse_dmarc(txt_records(f"_dmarc.{domain}", session))

    dkim_found = []
    for sel in selectors:
        recs = txt_records(f"{sel}._domainkey.{domain}", session)
        if any("v=DKIM1" in r or "p=" in r for r in recs):
            dkim_found.append(sel)

    issues = []
    issues.extend(spf["issues"])
    issues.extend(dmarc["issues"])
    if not dkim_found:
        issues.append("no DKIM record found for the checked selectors")
    if not mx:
        issues.append("no MX records (domain cannot receive mail)")

    days_to_expiry = None
    if reg["expiresAt"]:
        try:
            exp = datetime.fromisoformat(
                reg["expiresAt"].replace("Z", "+00:00"))
            days_to_expiry = (exp - datetime.now(timezone.utc)).days
            if days_to_expiry < 0:
                issues.append("domain registration has expired")
            elif days_to_expiry <= 30:
                issues.append(f"domain expires in {days_to_expiry} days")
        except ValueError:
            pass
    if rdap_error:
        issues.append(f"registration data unavailable: {rdap_error}")

    score = 100
    if not spf["record"]:
        score -= 25
    if spf["allMechanism"] and spf["allMechanism"].startswith("+"):
        score -= 20
    elif spf["allMechanism"] and spf["allMechanism"].startswith("~"):
        score -= 5
    if spf["recordCount"] > 1:
        score -= 15
    if spf["lookupCount"] > 10:
        score -= 10
    if not dmarc["record"]:
        score -= 25
    elif dmarc["policy"] == "none":
        score -= 15
    if not dkim_found:
        score -= 10
    if not mx:
        score -= 10
    if days_to_expiry is not None and days_to_expiry <= 30:
        score -= 20
    score = max(0, min(100, score))

    audit = {
        "registrar": reg["registrar"],
        "createdAt": reg["createdAt"],
        "expiresAt": reg["expiresAt"],
        "daysToExpiry": days_to_expiry,
        "domainStatus": sorted(reg["status"]),
        "nameservers": sorted(set(reg["nameservers"] or ns)),
        "mxRecords": sorted(mx),
        "caaRecords": sorted(caa),
        "spfRecord": spf["record"],
        "spfAllMechanism": spf["allMechanism"],
        "spfLookupCount": spf["lookupCount"],
        "dmarcRecord": dmarc["record"],
        "dmarcPolicy": dmarc["policy"],
        "dkimSelectorsFound": sorted(dkim_found),
        "emailAuthScore": score,
        "issues": sorted(set(issues)),
    }
    nothing_worked = rdap_data is None and not mx and not txts and not ns
    return audit, ("RDAP and DNS returned nothing" if nothing_worked else None)


def audit_hash(audit):
    canon = json.dumps(audit, sort_keys=True, ensure_ascii=False)
    return hashlib.sha256(canon.encode()).hexdigest()


def changed_fields(old, new):
    groups = {
        "registration": ("registrar", "createdAt", "expiresAt", "domainStatus"),
        "nameservers": ("nameservers",),
        "mailRouting": ("mxRecords",),
        "spf": ("spfRecord", "spfAllMechanism", "spfLookupCount"),
        "dmarc": ("dmarcRecord", "dmarcPolicy"),
        "dkim": ("dkimSelectorsFound",),
        "score": ("emailAuthScore",),
    }
    out = []
    for name, keys in groups.items():
        if any(old.get(k) != new.get(k) for k in keys):
            out.append(name)
    return out


def process_domains(domains, opts, state_get, state_set, run_id, log,
                    session=None):
    """Returns (rows, stats). stats: domainsAudited, domainsFailed,
    changesDelivered."""
    session = session or requests.Session()
    selectors = opts.get("dkimSelectors") or DEFAULT_SELECTORS
    only_changes = opts.get("onlyChanges", True)
    fetched_at = now_iso()
    rows = []
    stats = {"domainsAudited": 0, "domainsFailed": 0, "changesDelivered": 0}

    for raw in domains:
        domain = normalise_domain(raw)
        if not domain or "." not in domain:
            continue
        audit, error = audit_domain(domain, selectors, session)
        if error:
            stats["domainsFailed"] += 1
            rows.append({
                "domain": domain, "changeType": "audit-failed",
                "changedFields": [], "registrar": None, "createdAt": None,
                "expiresAt": None, "daysToExpiry": None, "domainStatus": [],
                "nameservers": [], "mxRecords": [], "caaRecords": [],
                "spfRecord": None, "spfAllMechanism": None,
                "spfLookupCount": None, "dmarcRecord": None,
                "dmarcPolicy": None, "dkimSelectorsFound": [],
                "emailAuthScore": None, "issues": [],
                "error": error, "fetchedAt": fetched_at, "runId": run_id,
            })
            log(f"{domain}: audit failed ({error})")
            continue

        stats["domainsAudited"] += 1
        key = state_key(domain)
        old_state = state_get(key) or {}
        old_audit = old_state.get("audit")
        h = audit_hash(audit)

        if old_audit is None:
            change_type, fields = "new", []
        elif old_state.get("hash") != h:
            change_type, fields = "changed", changed_fields(old_audit, audit)
        else:
            change_type, fields = "current", []

        if change_type in ("new", "changed") or not only_changes:
            rows.append({
                "domain": domain, "changeType": change_type,
                "changedFields": fields, "error": None,
                "fetchedAt": fetched_at, "runId": run_id, **audit,
            })
            if change_type in ("new", "changed"):
                stats["changesDelivered"] += 1

        state_set(key, {"audit": audit, "hash": h, "updatedAt": fetched_at})
        log(f"{domain}: score={audit['emailAuthScore']}, "
            f"change={change_type}, issues={len(audit['issues'])}")

    return rows, stats
