import requests, pandas as pd, time, json
from datetime import datetime, timedelta

NVD_API_KEY = "EDCE3A69-C06C-467D-90C7-8BDD8203EDF0"          # без ключа будет медленно, но работает
SNAPSHOT = datetime.now().strftime("%Y-%m-%d")
CORE_CPE = ["cpe:2.3:a:jupyter:jupyter_server", "cpe:2.3:a:jupyter:jupyterlab",
            "cpe:2.3:a:jupyter:notebook"]
ADJ_CPE  = ["cpe:2.3:a:jupyter:jupyter_server_proxy", "cpe:2.3:a:jupyter:jupyterhub",
            "cpe:2.3:a:jupyter:jupyterlab_desktop", "cpe:2.3:a:jupyter:jupyterlab_git"]
PKG2CPE  = {"jupyter-server": CORE_CPE[0], "jupyterlab": CORE_CPE[1], "notebook": CORE_CPE[2]}
H = {"apiKey": NVD_API_KEY} if NVD_API_KEY else {}
db = {}

def blank(cve):
    return {"cve_id": cve, "ghsa_id": "", "osv_id": "", "bdu_id": "", "published_cve": "",
            "published_bdu": "", "cwe": "", "cwe_source": "", "cvss31_nvd": "", "cvss31_cna": "",
            "cvss40": "", "cvss_bdu": "", "cvss_bdu_version": "", "epss": "", "epss_percentile": "",
            "epss_date": "", "in_kev": "No", "kev_date_added": "", "affected": "", "fixed_version": "",
            "fix_commit": "", "fix_date": "", "reporter": "", "channel": "", "product": "",
            "snapshot_date": SNAPSHOT}

def cpe_class(rec):
    """Возвращает 'core', 'adjacent' или None по CPE записи NVD."""
    for node in rec.get("configurations", []):
        for m in node.get("nodes", []):
            for c in m.get("cpeMatch", []):
                crit = c.get("criteria", "")
                if any(crit.startswith(p) for p in CORE_CPE): return "core"
                if any(crit.startswith(p) for p in ADJ_CPE):  return "adjacent"
    return None

# ---------- 1. OSV: мастер-список ----------
print("[OSV] ...")
for pkg, cpe in PKG2CPE.items():
    r = requests.post("https://api.osv.dev/v1/query",
                      json={"package": {"name": pkg, "ecosystem": "PyPI"}}, timeout=60)
    for v in r.json().get("vulns", []):
        aliases = v.get("aliases", [])
        cve = next((a for a in aliases if a.startswith("CVE-")), None)
        if not cve:  # GHSA/PYSEC без CVE — тоже храним (бюллетень без номера CVE)
            cve = v["id"]
        d = db.setdefault(cve, blank(cve))
        d["osv_id"] = v["id"]
        d["ghsa_id"] = next((a for a in aliases if a.startswith("GHSA-")), d["ghsa_id"])
        d["product"] = d["product"] or cpe
        d["affected"] = "; ".join(f"{a['package']['name']}:{r_['events']}"
            for a in v.get("affected", []) for r_ in a.get("ranges", []) if r_.get("type") == "ECOSYSTEM")[:200]
        for a in v.get("affected", []):
            for rg in a.get("ranges", []):
                for ev in rg.get("events", []):
                    if "fixed" in ev:
                        d["fixed_version"] = (d["fixed_version"] + "," + ev["fixed"]).strip(",")
                    if rg.get("type") == "GIT" and "fixed" in ev:
                        d["fix_commit"] = ev["fixed"]
        d["channel"] = d["channel"] or "OSV/PyPI"
    time.sleep(0.3)

# ---------- 2. NVD: точечное обогащение по cveId + фильтр по CPE ----------
print("[NVD] обогащение по cveId ...")
for cve in [k for k in db if k.startswith("CVE-")]:
    for attempt in range(3):
        try:
            r = requests.get("https://services.nvd.nist.gov/rest/json/cves/2.0",
                             headers=H, params={"cveId": cve}, timeout=60)
            if r.status_code == 404:  # CVE ещё не в NVD (Awaiting) — оставляем как есть
                break
            r.raise_for_status()
            rec = r.json()["vulnerabilities"][0]["cve"]
            cls = cpe_class(rec)
            d = db[cve]
            d["product"] = cls or d["product"]
            d["published_cve"] = rec.get("published", "")[:10]
            for w in rec.get("weaknesses", []):
                for desc in w.get("description", []):
                    if desc.get("lang") == "en":
                        d["cwe"] = d["cwe"] or desc["value"]
                        d["cwe_source"] = "NVD" if w.get("source") == "nvd@nist.gov" else "CNA"
            m = rec.get("metrics", {})
            for key, fld in [("cvssMetricV31", "v31"), ("cvssMetricV40", "v40")]:
                for e in m.get(key, []):
                    s, sc = e["source"], e["cvssData"]["baseScore"]
                    if fld == "v31":
                        if s == "nvd@nist.gov": d["cvss31_nvd"] = sc
                        else: d["cvss31_cna"] = sc
                    else: d["cvss40"] = sc
            for ref in rec.get("references", []):
                if "Patch" in ref.get("tags", []) and "/commit/" in ref["url"]:
                    d["fix_commit"] = d["fix_commit"] or ref["url"].split("/commit/")[1][:12]
            break
        except Exception as ex:
            time.sleep(20 * (attempt + 1))
    time.sleep(0.6 if not NVD_API_KEY else 0.1)

# ---------- 3. NVD: контрольная выгрузка окнами по 120 дней (404 = пусто) ----------
print("[NVD] контрольные окна 2020-2026 ...")
cur = datetime(2020, 1, 1); end = datetime.now()
while cur < end:
    ce = min(cur + timedelta(days=119), end)
    r = requests.get("https://services.nvd.nist.gov/rest/json/cves/2.0", headers=H, params={
        "keywordSearch": "jupyter", "pubStartDate": cur.strftime("%Y-%m-%dT00:00:00.000"),
        "pubEndDate": ce.strftime("%Y-%m-%dT23:59:59.999"), "resultsPerPage": 2000}, timeout=60)
    if r.status_code == 200:
        for item in r.json().get("vulnerabilities", []):
            rec = item["cve"]; cve = rec["id"]
            if cpe_class(rec) != "core":  # ← вот здесь отсеиваются dask/lsp/proxy/hub
                continue
            if cve not in db:
                db[cve] = blank(cve); db[cve]["product"] = "core"
                db[cve]["published_cve"] = rec.get("published", "")[:10]
    # 404/503 — окно пустое или NVD чинят, просто идём дальше
    cur = ce + timedelta(days=1); time.sleep(1 if NVD_API_KEY else 6)

# ---------- 4. EPSS пачкой + KEV ----------
print("[EPSS/KEV] ...")
kev = {v["cveID"]: v["dateAdded"] for v in requests.get(
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
    timeout=60).json().get("vulnerabilities", [])}
cves = [k for k in db if k.startswith("CVE-")]
for i in range(0, len(cves), 100):  # batch endpoint
    r = requests.get("https://api.first.org/data/v1/epss",
                    params={"cve": ",".join(cves[i:i+100])}, timeout=60)
    for row in r.json().get("data", []):
        d = db.get(row["cve"])
        if d: d["epss"], d["epss_percentile"], d["epss_date"] = row["epss"], row["percentile"], row["date"]
for cve in cves:
    if cve in kev:
        db[cve]["in_kev"], db[cve]["kev_date_added"] = "Yes", kev[cve]

# ---------- 5. CSV ----------
cols = ["cve_id","ghsa_id","osv_id","bdu_id","published_cve","published_bdu","cwe","cwe_source",
        "cvss31_nvd","cvss31_cna","cvss40","cvss_bdu","cvss_bdu_version","epss","epss_percentile",
        "epss_date","in_kev","kev_date_added","affected","fixed_version","fix_commit","fix_date",
        "reporter","channel","product","snapshot_date"]
df = pd.DataFrame(db.values())
for c in cols:
    if c not in df: df[c] = ""
df[cols].sort_values("published_cve").to_csv("kubsec_4.csv", index=False, encoding="utf-8-sig")
print(f"OK: {len(df)} записей → vulnerabilities.csv")