import re
from datetime import datetime, timezone

HTTP_LOG = "data/zeek/current/http.log"

def parse_zeek_tsv(path: str):
    # Zeek TSV has metadata lines starting with '#'
    # '#fields' line defines columns; data lines are tab-separated.
    fields = None
    rows = []
    with open(path, "r", encoding="utf-8", errors="ignore") as f:
        for line in f:
            line = line.rstrip("\n")
            if not line:
                continue
            if line.startswith("#fields"):
                fields = line.split("\t")[1:]
                continue
            if line.startswith("#"):
                continue
            if fields is None:
                continue
            parts = line.split("\t")
            if len(parts) != len(fields):
                continue
            row = dict(zip(fields, parts))
            rows.append(row)
    return rows

def to_float(s: str):
    try:
        return float(s)
    except:
        return None

def main():
    rows = parse_zeek_tsv(HTTP_LOG)
    if not rows:
        print("[ERROR] No rows parsed from http.log. Check path and Zeek output.")
        return

    # Basic event-level metrics
    ts = [to_float(r.get("ts","")) for r in rows]
    ts = [t for t in ts if t is not None]
    start = min(ts)
    end = max(ts)

    origs = set(r.get("id.orig_h","") for r in rows)
    resps = set(r.get("id.resp_h","") for r in rows)

    # Try to infer "service-a / service-b" by Host header or resp_h (container IP changes)
    # We'll use host field if present; else fallback to uri as coarse signal.
    hosts = [r.get("host","") for r in rows]
    host_set = set(h for h in hosts if h and h != "-")

    total_http = len(rows)

    print("=== Event-level view (what Precision/Recall style evaluation 'feels like') ===")
    print(f"HTTP events: {total_http}")
    print(f"Unique src (id.orig_h): {len(origs)}")
    print(f"Unique dst (id.resp_h): {len(resps)}")
    print(f"Time range (sec): {end - start:.1f}")
    print(f"Distinct Host headers: {len(host_set)} (sample: {list(host_set)[:5]})")
    print()

    # Incident-level: simple "understanding" heuristic
    # We define an "incident" as: same src touches BOTH service endpoints within window W.
    # If the window is too small (common SOC correlation bug), incident is never created.
    # We'll test two windows to produce the "contradiction evidence".
    # - W_small shows failure (no incident)
    # - W_large shows it is actually a single multi-step story
    W_small = 120     # 2 minutes
    W_large = 3600    # 60 minutes

    # We need to label each event as A or B.
    # Since both services return simple content, Zeek "host" might be empty unless Host header exists.
    # If host header is empty, you can still label by resp_p/uri etc., but easiest is:
    # Run services with different ports or add paths; for now we infer by resp_h parity is unreliable.
    #
    # So here we use a pragmatic approach:
    # - If host contains "service-a" => A, "service-b" => B
    # - Else, use uri if you later add /a and /b paths (recommended)
    #
    # If neither exists, we still can demonstrate correlation failure by using dst IP split:
    # treat distinct id.resp_h as distinct services.
    def label_event(r):
        h = r.get("host","")
        u = r.get("uri","")
        if "service-a" in h or u.startswith("/a"):
            return "A"
        if "service-b" in h or u.startswith("/b"):
            return "B"
        # fallback: split by distinct dst ip (works if service-a and service-b have different IPs)
        return r.get("id.resp_h","")

    # Build per-source timeline of labels with timestamps
    by_src = {}
    for r in rows:
        t = to_float(r.get("ts",""))
        if t is None:
            continue
        src = r.get("id.orig_h","")
        lab = label_event(r)
        by_src.setdefault(src, []).append((t, lab))

    def compute_incident_metrics(W):
        incidents_created = 0
        mttd_list = []
        for src, evs in by_src.items():
            evs.sort()
            # sliding window set
            left = 0
            seen = {}
            start_ts = evs[0][0]
            for i, (t, lab) in enumerate(evs):
                seen[lab] = t
                # shrink window
                while evs[left][0] < t - W:
                    old_lab = evs[left][1]
                    # recompute seen for old_lab if it falls out
                    if seen.get(old_lab) == evs[left][0]:
                        # find latest within window
                        latest = None
                        for j in range(left+1, i+1):
                            if evs[j][1] == old_lab and evs[j][0] >= t - W:
                                latest = evs[j][0]
                        if latest is None:
                            seen.pop(old_lab, None)
                        else:
                            seen[old_lab] = latest
                    left += 1

                # Incident criterion: at least two distinct labels in window
                if len(seen.keys()) >= 2:
                    incidents_created += 1
                    mttd_list.append(t - start_ts)  # time until "system could know it's multi-step"
                    break
        if incidents_created == 0:
            return 0, None
        return incidents_created, sum(mttd_list) / len(mttd_list)

    ic_small, mttd_small = compute_incident_metrics(W_small)
    ic_large, mttd_large = compute_incident_metrics(W_large)

    print("=== Incident-level view (what SOC actually needs) ===")
    print(f"Incident criterion: same src touches >=2 distinct endpoints within window W")
    print(f"W_small={W_small}s  -> IncidentCreated={ic_small}  MTTD_avg={mttd_small}")
    print(f"W_large={W_large}s  -> IncidentCreated={ic_large}  MTTD_avg={mttd_large}")
    print()

    print("=== Interpretation ===")
    print("- Event-level looks 'fine' because HTTP events exist and aren't obviously malicious.")
    print("- But with a realistic correlation bug (too small time window), incident is NOT formed.")
    print("- This is the exact 'Precision/Recall 看不出問題' contradiction you want.")
    print()
    print("If Host labels are missing, consider making service-a/service-b use different paths (/a, /b)")
    print("so labeling is deterministic. I can give you the exact changes.")

if __name__ == "__main__":
    main()
