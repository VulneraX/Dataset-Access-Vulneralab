# T-Pot Honeypot Event Dataset v2 — International Enriched Dataset

**Files:** `dataset_tpot_2.csv` · `dataset_tpot_2.parquet` · **Records:** 406,079 · **Columns:** 57
**CSV size:** 140,411,533 bytes (≈ 134 MiB) · **SHA-256:** `c6ff111378128a9c3fae3c7df45384950afe6804005b0a5bace2f4c75612a256`
**Parquet size:** 5,681,714 bytes (≈ 5.4 MiB) · **SHA-256:** `996c1c063c6610b08ae168cef7cd59d59fa9472eff92521c6ef3566e75d91a29`

A cleaned, classified, and internationally enriched event-level dataset of unsolicited internet traffic captured by a [T-Pot](https://github.com/telekom-security/tpotce) multi-honeypot platform. Each row is one logged event (an IDS alert, a protocol anomaly, an application-layer record, a TLS/HTTP fingerprint, or an SSH/ICS honeypot interaction) enriched with time features, per-source-IP aggregates, a coarse **heuristic** attack label, a cyber-kill-chain stage, and IP-level geolocation (country, continent, ASN, organization).

Supporting files:

| File | SHA-256 | Purpose |
|---|---|---|
| `data_dictionary.csv` | `e17f0c2e8e954171f4eac3efc5c4d83db46a80aa62eec0c42b9465b7766412f6` | Per-column type, role (A/B/C/T), description, notes |
| `label_mapping.csv` | `c27ba1f852f9da7ed39ab6b5699db690b7dee6f1c6c2f2c4e0af35fa369d4b09` | `attack_label_id` → `attack_label` |

> **Read this first.** The label is a **rule-based heuristic** that is almost fully determined by `event_type` (98.11 % reproducibility). Several columns are label-leaking, constant-per-IP, or look-ahead aggregates. The dataset is useful for descriptive and international studies of honeypot traffic and for careful experiments on source-IP behaviour, but it is **not** a ready-made supervised benchmark for general intrusion detection. Sections [4](#4-label-and-classification), [5](#5-usability-classification-by-column) and [10](#10-known-issues-and-limitations) explain what to use and what to avoid.

This document follows the spirit of *Datasheets for Datasets* (Gebru et al.). All statistics below were computed directly from `dataset_tpot_2.parquet`; fields marked **TODO** are facts only the data owner can supply.

---

## Table of contents

1. [At a glance](#1-at-a-glance)
2. [Provenance and collection](#2-provenance-and-collection)
3. [What is new in v2](#3-what-is-new-in-v2)
4. [Label and classification](#4-label-and-classification)
5. [Usability classification by column](#5-usability-classification-by-column)
6. [Data dictionary (summary)](#6-data-dictionary-summary)
7. [Descriptive statistics](#7-descriptive-statistics)
8. [International enrichment](#8-international-enrichment)
9. [Attack-chain and external-stage enrichment](#9-attack-chain-and-external-stage-enrichment)
10. [Known issues and limitations](#10-known-issues-and-limitations)
11. [Recommended preprocessing and train/test split](#11-recommended-preprocessing-and-traintest-split)
12. [Suitable and unsuitable research uses](#12-suitable-and-unsuitable-research-uses)
13. [Ethics, privacy and responsible use](#13-ethics-privacy-and-responsible-use)
14. [Reproducibility](#14-reproducibility)
15. [Citation, license, maintenance](#15-citation-license-maintenance)
16. [Ringkasan Bahasa Indonesia](#16-ringkasan-bahasa-indonesia)

---

## 1. At a glance

| Property | Value |
|---|---|
| Format | CSV (comma-delimited, one header row) and Parquet (zstd) |
| Records / columns | 406,079 / 57 |
| Exact duplicate rows removed | 21,606 |
| Unique source IPs | 11,858 (IPv4 only) |
| Sensors | `suricata` 288,254 (70.98 %), `fatt` 117,825 (29.02 %) |
| Main collection window | 2026-10-14 02:55:26 UTC → 2026-11-13 14:31:53 UTC (31 calendar dates, first and last partial) |
| Target columns | `attack_label` (7 classes), plus derived `label_group`, `attack_stage`, `is_attack` |
| International coverage | 93 countries · 6 continents · 431 ASNs · 560 organizations (100 % of source IPs) |
| Attack-chain coverage | 78,534 rows (19.34 %) matched to attack-chain logs |
| External-stage coverage | 34,830 rows (8.58 %) matched to raw-log attack stages |
| Payloads / credentials | **Not stored**; credential/command columns were constant and are removed |

## 2. Provenance and collection

The dataset combines three inputs:

1. **Tabular T-Pot export** (427,807 rows × 27 columns) — the starting point; already contained `attack_label`, time features, port features and per-IP aggregates.
2. **Raw T-Pot log exports** (JSONL: `attack-chain-*` and `logstash-*`) — used to extract attack-chain context and external attack-stage labels keyed by `src_ip`.
3. **IP geolocation** — country, country code, continent, region, city, latitude, longitude, timezone, ISP, organization and ASN, obtained from the public **ip-api.com** batch service.

**Important temporal caveat.** The tabular export covers **October–November 2026**. The raw log exports cover **March–May 2026** (attack chains) and **April 2026** (logstash). The two periods do **not** overlap, so attack-chain and external-stage fields are joined **by source IP only** and should be treated as descriptive context, not as labels for the same event. Geolocation is IP-based and approximately stable over months.

What the data shows:

- `suricata` (network IDS/NSM: alerts, anomalies, protocol records) and `fatt` (TLS/HTTP fingerprinting).
- One network flow can produce several rows (e.g. an `anomaly` and an `http` record with the same timestamp and ports).
- No payloads, credentials, signature names, or fingerprint hashes are present.

What is **not** documented and should be completed by the data owner before publication:

| Item | Status |
|---|---|
| Dataset title, authors, affiliation, contact | **TODO** |
| Deployment (hosting provider, country/region, number of sensor hosts, T-Pot version, exposed services) | **TODO** |
| Exact labeling rules and code used to build `attack_label` | **TODO** (inferred behaviour described in §4) |
| Whether any filtering, sampling or anonymisation was applied before the original export | **TODO** |

## 3. What is new in v2

Compared with the v1 tabular file, v2 applies the following transformations:

1. **Source-IP reconstruction.** 39,163 rows (9.64 %) stored `src_ip` as a number with dots removed and octets zero-padded (e.g. `139162116160` = `139.162.116.160`). These were deterministically reconstructed into canonical IPv4 addresses; a provenance flag `src_ip_is_reconstructed` is provided.
2. **Cleaning.** Removed 21,606 exact duplicate rows, 67 RFC 1918 / internal source IPs, and 55 Cowrie/Conpot rows (the primary subset is `suricata` + `fatt`).
3. **Constant columns dropped.** `attacker_os`, `has_malware_cmd`, `has_credentials`, `username_len`, `password_len`, `cmd_len` (constant after Cowrie exclusion) and the constant `geo_matched` flag.
4. **Timestamp normalization.** All timestamps unified to UTC ISO-8601 with microseconds (`timestamp_utc`) plus `date`.
5. **Sentinel handling.** `-1` in `src_port` / `dest_port` recoded to missing (`NA`).
6. **Classification columns added.** `label_group`, `attack_stage`, `attack_stage_rank`, `attack_label_id`, `is_attack`.
7. **International enrichment added.** 12 `geo_*` columns (country, continent, ASN, organization, coordinates, timezone, ISP).
8. **External context added.** 11 `chain_*` columns from attack-chain logs and 4 `external_attack_stage*` columns from raw logs, with coverage flags.

## 4. Label and classification

### 4.1 `attack_label` (target)

| Class | Rows | Share | Observed composition (inferred) |
|---|--:|--:|---|
| Network_Activity | 143,176 | 35.26 % | Application records without an alert (`http`, `ssh`, `tls`, `fileinfo`). |
| Reconnaissance_Scan | 120,840 | 29.76 % | All `fatt` rows plus some Suricata scan records. |
| Other_Alert | 73,673 | 18.14 % | Suricata alerts without a more specific category. |
| Protocol_Anomaly | 59,862 | 14.74 % | Every Suricata `anomaly` event. |
| Web_Attack | 4,646 | 1.14 % | Alert / `http` / `fileinfo` web-attack records. |
| Normal_or_Flow | 3,848 | 0.95 % | Protocol-specific records (SIP, SNMP, IKE, SMB, TFTP, QUIC, Kerberos, etc.). |
| Exploit_Malware | 34 | 0.008 % | Suricata severity-1 alerts. |

Class IDs are in `label_mapping.csv` (alphabetical encoding):

| `attack_label_id` | `attack_label` |
|--:|---|
| 0 | Exploit_Malware |
| 1 | Network_Activity |
| 2 | Normal_or_Flow |
| 3 | Other_Alert |
| 4 | Protocol_Anomaly |
| 5 | Reconnaissance_Scan |
| 6 | Web_Attack |

### 4.2 Derived classification columns

| Column | Definition |
|---|---|
| `label_group` | Coarse group: `Attack`, `Reconnaissance`, `Anomaly`, `Alert_Generic`, `Activity`. |
| `attack_stage` | Cyber-kill-chain stage derived from `attack_label`: `0-Other`, `1-Reconnaissance`, `2-CredentialAccess`, `3-Exploitation`, `4-PostExploitation`. |
| `attack_stage_rank` | Numeric rank of `attack_stage` (0–4). |
| `is_attack` | 1 if `attack_label ∈ {Reconnaissance_Scan, Web_Attack, Exploit_Malware, Brute_Force, Post_Exploitation}`. |

**Distribution of derived labels**

| `label_group` | Rows | Share |
|---|--:|--:|
| Activity | 147,024 | 36.20 % |
| Reconnaissance | 120,840 | 29.76 % |
| Alert_Generic | 73,673 | 18.14 % |
| Anomaly | 59,862 | 14.74 % |
| Attack | 4,680 | 1.15 % |

| `attack_stage` | Rows | Share |
|---|--:|--:|
| `0-Other` | 280,559 | 69.09 % |
| `1-Reconnaissance` | 120,840 | 29.76 % |
| `3-Exploitation` | 4,680 | 1.15 % |

`is_attack`: 0 = 280,559 (69.09 %), 1 = 125,520 (30.91 %).

Stages `2-CredentialAccess` and `4-PostExploitation` do not appear in the primary subset because the Cowrie rows that carry Brute-Force and post-exploitation events were excluded. The mapping is kept for compatibility with datasets that include those sensors.

**Label properties**

1. **Near-deterministic in `event_type`.** Predicting the majority label for each `event_type` reproduces 98.11 % of labels. Treat high accuracy that includes `event_type` (or its proxies) as circular.
2. **Classes are not independent.** `Network_Activity` and `Protocol_Anomaly` are often two log records of the same flow.
3. **"Normal" does not mean benign.** A honeypot receives only unsolicited traffic; `Normal_or_Flow` and `Network_Activity` describe record type, not verified harmless traffic.

## 5. Usability classification by column

Role codes: **A** recommended feature · **B** conditional · **C** do not use as model input · **T** target · **ID/TIME/META** metadata · **LABEL/GEO/CHAIN/EXTERNAL_STAGE/FLAG** derived or enrichment.

| Tier | Meaning | Columns |
|---|---|---|
| **A: Recommended features** | Behavioural, no direct link to label construction. | `hour`, `day_of_week`, `is_weekend`, `dest_port`, `port_group` |
| **B: Conditional** | Usable only with precautions. | `src_port`, `proto` (confounded with sensor), `bytes_toserver`, `bytes_toclient`, `pkts_toserver` (alert rows only; `log1p`), `has_web_payload` (possibly co-derived), `ip_total_events`, `ip_unique_ports`, `ip_alert_count`, `is_multiport_scan` (**whole-file look-ahead**) |
| **C: Do not use as input** | Label-defining, identifier, or metadata. | `event_type`, `sensor`, `suricata_severity` (leakage); `src_ip` (group key) |
| **T: Target** | | `attack_label`, `attack_label_id` |
| **LABEL** | Derived labels. | `label_group`, `attack_stage`, `attack_stage_rank`, `is_attack` |
| **TIME / META** | Time index and provenance. | `timestamp_utc`, `date`, `src_ip_is_reconstructed` |

**Rows**

| Subset | Rows | Recommendation |
|---|--:|---|
| Primary subset (`suricata` + `fatt`), de-duplicated, public IPs | **406,079** | Main analysis/modelling subset. |
| `suricata` only | 288,254 | Best subset when the target must vary within the sensor. |
| `fatt` | 117,825 | Single label (`Reconnaissance_Scan`); unsuitable as a supervised target, useful for descriptive/unsupervised work. |
| Exact duplicates removed | 21,606 | Removed. |
| RFC 1918 source IPs | 67 | Removed. |
| Cowrie + Conpot | 55 | Excluded from the primary subset (different period, too small). |
| `dest_port` missing | 65,739 | Keep (ICMP and similar); sentinel already recoded to `NA`. |

## 6. Data dictionary (summary)

Full per-column descriptions, dtypes and notes are in `data_dictionary.csv`. Grouped summary:

| Role | Count | Columns |
|---|--:|---|
| A | 5 | `hour`, `day_of_week`, `is_weekend`, `dest_port`, `port_group` |
| B | 10 | `src_port`, `proto`, `bytes_toserver`, `bytes_toclient`, `pkts_toserver`, `has_web_payload`, `ip_total_events`, `ip_unique_ports`, `ip_alert_count`, `is_multiport_scan` |
| C | 3 | `sensor`, `event_type`, `suricata_severity` |
| T | 2 | `attack_label`, `attack_label_id` |
| ID | 1 | `src_ip` |
| TIME | 2 | `timestamp_utc`, `date` |
| META | 1 | `src_ip_is_reconstructed` |
| LABEL | 4 | `label_group`, `attack_stage`, `attack_stage_rank`, `is_attack` |
| GEO | 12 | `geo_country`, `geo_country_code`, `geo_continent`, `geo_region`, `geo_city`, `geo_lat`, `geo_lon`, `geo_timezone`, `geo_isp`, `geo_org`, `geo_asn`, `geo_as_org` |
| CHAIN | 11 | `chain_n_chains`, `chain_severity`, `chain_is_multistage`, `chain_max_rank`, `chain_max_stage`, `chain_max_event_count`, `chain_honeypots`, `chain_stages`, `chain_first_seen`, `chain_last_seen`, `chain_ip_rep` |
| EXTERNAL_STAGE | 4 | `external_attack_stage`, `external_attack_stage_max_rank`, `external_attack_stage_records`, `external_attack_stage_values` |
| FLAG | 2 | `chain_matched`, `external_stage_matched` |

Removed constant columns (documented in `data_dictionary.csv`): `attacker_os`, `has_malware_cmd`, `has_credentials`, `username_len`, `password_len`, `cmd_len`, `geo_matched`.

## 7. Descriptive statistics

All counts are for the 406,079-row primary subset.

**Sensors**

| Sensor | Rows | Share |
|---|--:|--:|
| suricata | 288,254 | 70.98 % |
| fatt | 117,825 | 29.02 % |

**Event types (top 15 of 24)**

| `event_type` | Rows |
|---|--:|
| http | 125,294 |
| event (fatt) | 117,825 |
| alert | 79,407 |
| anomaly | 59,862 |
| ssh | 17,625 |
| sip | 2,238 |
| fileinfo | 1,248 |
| tls | 970 |
| snmp | 587 |
| ike | 455 |
| smb | 135 |
| tftp | 121 |
| bittorrent_dht | 113 |
| quic | 91 |
| krb5 | 82 |

**Protocols (`proto`)**: TCP 218,735; HTTP 95,587; ICMP 65,691; TLS 22,210; UDP 3,799; IP-IN-IP 29; GQUIC 27; SSH 1. The layer differs by sensor (transport for Suricata, application for fatt), so `proto` is confounded with `sensor`.

**Ports.** 12,926 distinct `dest_port`. Top values: 80 (254,050), missing (65,739), 8080 (27,390), 64295 (20,322), 8081 (10,098), 443 (1,190), 161 (590), 500 (547), 5060 (436), 64297 (392). `port_group`: well-known 256,668 (63.20 %), unknown 65,739 (16.19 %), registered 53,265 (13.12 %), dynamic 30,407 (7.49 %). Ports 64295/64297 may reflect scanning of the platform's management interfaces rather than honeypot services.

**Traffic volume.** Non-zero `bytes_*` / `pkts_*` appear only on alert rows (79,368 rows with `bytes_toserver > 0`). Median alert: 202 bytes to server, 54 bytes to client, 3 packets. Heavy tails: `bytes_toserver` p99.9 = 22,124,951, max 77,444,227; `bytes_toclient` p99.9 = 3,946,071,088, max 12,788,648,116; `pkts_toserver` p99.9 = 290,156, max 1,022,529. Apply `log1p`.

**Source IPs.** 11,858 unique IPv4 addresses; median 3 rows per IP. The top IP contributes 16.09 % of all rows; the top 10 contribute 31.67 %. Results can be dominated by a few actors, so report with and without the most active sources.

**Time.** 31 calendar dates; 5,781–44,638 rows/day. Hourly peaks at 04:00 UTC (37,508 rows), 12:00 (29,525) and 23:00 (26,519).

**Other indicators.** `has_web_payload = 1` in 1,924 rows (0.47 %). `is_multiport_scan = 1` in 24,645 rows (6.07 %).

## 8. International enrichment

Every source IP in the primary subset was geolocated, giving **100 % coverage** (93 countries, 431 ASNs, 560 organizations).

**Continents**

| Continent | Rows | Share |
|---|--:|--:|
| Europe | 252,311 | 62.13 % |
| North America | 95,942 | 23.63 % |
| Asia | 42,748 | 10.53 % |
| Oceania | 6,998 | 1.72 % |
| South America | 6,300 | 1.55 % |
| Africa | 1,780 | 0.44 % |

**Top 10 countries**

| Country | Rows | Share |
|---|--:|--:|
| France | 96,858 | 23.85 % |
| Netherlands | 85,980 | 21.17 % |
| United States | 85,786 | 21.13 % |
| Germany | 19,060 | 4.69 % |
| United Kingdom | 14,252 | 3.51 % |
| Singapore | 13,557 | 3.34 % |
| Canada | 10,079 | 2.48 % |
| Hong Kong | 8,739 | 2.15 % |
| Poland | 7,884 | 1.94 % |
| Belgium | 7,540 | 1.86 % |

Other notable sources include India (6,316), Australia (6,248), Brazil (5,800), Austria (4,565), Sweden (3,970), Japan (3,838), South Korea (3,548), Taiwan (2,608), Romania (2,111) and Norway (2,045).

**Top organizations (ASN org)**

| Organization | Rows |
|---|--:|
| Cloudflare, Inc. | 224,226 |
| MEVSPACE sp. z o.o. | 65,476 |
| Google LLC | 27,978 |
| BANATSYNC SRL | 16,840 |
| TECHOFF SRV LIMITED | 5,485 |
| VPSVAULT.HOST LTD | 5,446 |
| Bucklog SARL | 4,018 |
| Google Ireland Limited | 3,778 |
| DigitalOcean, LLC | 3,727 |
| Censys, Inc. | 2,724 |

**Interpretation cautions**

- Geolocation is **approximate** and city-level; country and ASN are more reliable than city/coordinates.
- A large share of rows resolve to hosting, cloud, VPN or proxy providers (notably Cloudflare). This reflects shared infrastructure, not verified attacker identity or origin.
- Country/ASN describe the **source IP of the observed event**, which for some `fatt` records may not be the initiating (attacker) side.

## 9. Attack-chain and external-stage enrichment

**Attack-chain logs** (`chain_*`): 78,534 rows (19.34 %) belong to IPs that appear in the attack-chain exports.

| `chain_severity` (max observed per IP) | Rows |
|---|--:|
| Low | 73,866 |
| Low\|High | 2,701 |
| High | 830 |
| Low\|Medium\|High | 682 |
| Medium | 327 |
| Low\|Medium | 79 |
| Medium\|High | 49 |

`chain_is_multistage = 1` for 1,412 rows. Chain stages include reconnaissance, credential access, exploitation and post-exploitation.

**External attack stage** from raw logstash events (`external_attack_stage*`): 34,830 rows (8.58 %) matched.

| `external_attack_stage` | Rows |
|---|--:|
| `1-Reconnaissance` | 33,469 |
| `3-Exploitation` | 1,279 |
| `2-CredentialAccess` | 82 |

Because the raw logs cover a different period than the tabular data, these fields are **descriptive context joined by IP**, not event-level ground truth. Use them with `chain_matched` / `external_stage_matched` to control coverage.

## 10. Known issues and limitations

1. **Heuristic label.** `attack_label` is near-deterministic in `event_type` (98.11 % reproducibility). It is not manual annotation or verified ground truth.
2. **`fatt` has a single label.** 29.02 % of rows (all `fatt`) are `Reconnaissance_Scan`, and `proto ∈ {HTTP, TLS, GQUIC}` occurs mainly in `fatt`, so `proto` also leaks the sensor and hence the label.
3. **Look-ahead aggregates.** `ip_total_events`, `ip_unique_ports`, `ip_alert_count` and `is_multiport_scan` are computed over the whole file and contain future/test information. Recompute point-in-time for modelling.
4. **Geolocation is third-party and approximate.** Country/ASN from ip-api.com; city and coordinates are approximate; hosting/VPN/proxy infrastructure inflates some countries.
5. **Period mismatch for enrichment.** Main data are Oct–Nov 2026; attack-chain logs are Mar–May 2026 and logstash is Apr 2026. IP-keyed enrichment is descriptive only.
6. **Non-independent rows.** One flow can yield several rows; consecutive rows from the same IP are correlated. A random row-level split overestimates performance.
7. **Source concentration.** The top 10 IPs produce 31.67 % of rows; results can be dominated by a few actors.
8. **Reconstructed identifiers.** 39,163 rows (9.64 %) had `src_ip` stored numerically in the source and were reconstructed; use `src_ip_is_reconstructed` if provenance matters.
9. **Real public IP addresses.** The data contain real scanning/attacker IPs; an IP can be personal data in some jurisdictions.
10. **Field direction.** For some `fatt` records `src_ip` may not be the initiating side, so do not treat it blindly as the attacker in attribution work.
11. **No payloads or credentials.** Credential/command fields were constant after Cowrie exclusion and were dropped; no payload, signature ID/name, TLS fingerprint hash or inbound packet count is included.
12. **Single vantage point.** Provenance and deployment are undocumented; honeypot traffic is biased towards opportunistic scanning and does not represent a production network or the internet as a whole.

## 11. Recommended preprocessing and train/test split

Tested with pandas ≥ 2.0 and pyarrow. Use a **temporal** split, and preferably group by `src_ip`.

```python
import numpy as np
import pandas as pd

df = pd.read_parquet("dataset_tpot_2.parquet")
df = df.sort_values("timestamp_utc").reset_index(drop=True)

# Temporal 70/30 split (row-order is time-ordered)
k = int(len(df) * 0.70)
train, test = df.iloc[:k].copy(), df.iloc[k:].copy()

# Heavy-tailed counters: log1p
for c in ["bytes_toserver", "bytes_toclient", "pkts_toserver"]:
    train[c] = np.log1p(train[c])
    test[c] = np.log1p(test[c])

# Leakage-safe feature set (tier A + selected tier B)
FEATURES = ["hour", "day_of_week", "is_weekend", "src_port", "dest_port",
            "bytes_toserver", "bytes_toclient", "pkts_toserver", "has_web_payload"]
# Do NOT use: event_type, sensor, suricata_severity, src_ip, ip_* aggregates.
```

**Reference split statistics**

- Train / test: **284,255 / 121,824**
- Cut timestamp: `2026-11-01T12:29:11.941498Z`
- Share of test rows whose `src_ip` also appears in train: **67.6 %**

**Evaluation guidelines**

- Split by **time** and, where possible, **group by `src_ip`** (e.g. grouped cross-validation) so the same source does not appear in both sets.
- Report **macro-F1 and per-class precision/recall**, not accuracy alone; state which classes were merged or dropped.
- Treat `Exploit_Malware` (34 rows) as a rare-event case study.
- Report results **with and without** the most active source IPs.
- Always state whether `event_type`, `sensor`, `suricata_severity` and `ip_*` were used.
- For international analyses, stratify or report by `geo_continent` / `geo_country` / `geo_asn` and note the hosting/VPN concentration.

## 12. Suitable and unsuitable research uses

**Suitable**

- Descriptive characterisation of honeypot traffic: ports, protocols, time-of-day and day-level volume, source concentration.
- Source-IP behaviour and scan detection, with aggregates recomputed point-in-time.
- International/geographic profiling of unsolicited traffic (country, continent, ASN, organization).
- Unsupervised learning (clustering, anomaly detection) on behavioural features, evaluated against the heuristic label only as a weak reference.
- Teaching and methodology demonstrations on data leakage, temporal evaluation and IP enrichment.

**Not suitable**

- Claims of general-purpose network intrusion detection performance (heuristic label, single honeypot, no benign production traffic).
- Credential-attack, malware or post-exploitation analysis (credential/command fields are absent; Cowrie rows excluded).
- Precise geolocation or attribution of specific IPs/organizations without independent verification.
- Any study that treats `attack_label` or `attack_stage` as ground truth for the *intent* of the traffic.

## 13. Ethics, privacy and responsible use

- The data contain **real public IP addresses** of scanning/attacking hosts. Consider pseudonymising or prefix-preserving anonymisation before public redistribution; keep any mapping private.
- Geolocation was obtained from a **third-party service** (ip-api.com) and is approximate. Do not present it as exact or as proof of an attacker's physical location.
- **No usernames, passwords, commands or payloads** are stored.
- Do **not** use the dataset to block, attribute or accuse specific IPs/organizations without independent verification: many addresses are shared infrastructure, cloud hosts, VPNs/proxies or research scanners.
- Honeypot data is attacker-controlled input; treat derived artefacts accordingly.

## 14. Reproducibility

The build pipeline is reproducible with Python (pandas, pyarrow, openpyxl, orjson, pycountry-convert):

| Script | Purpose |
|---|---|
| `01_prepare.py` | Read the tabular export, reconstruct numeric `src_ip`, canonicalize, cache and list unique IPs |
| `03_geolocate.py` | Batch-geolocate unique IPs (country, continent, ASN, org, coordinates) with caching and rate-limit handling |
| `04_parse_jsonl.py` | Parse attack-chain and logstash logs for per-IP chain context and external attack stages |
| `05_build_dataset.py` | Clean, classify, merge enrichment, write CSV + Parquet |
| `06_data_dictionary.py` | Write `data_dictionary.csv` and `label_mapping.csv` |

Notes: IP geolocation depends on a live third-party service, so exact values may change on re-runs. Raw logs cover a different period than the tabular export.

## 15. Citation, license, maintenance

**Citation: TODO** (fill in before release):

```bibtex
@dataset{tpot_honeypot_dataset_v2_2026,
  title     = {<TITLE>},
  author    = {<AUTHORS>},
  year      = {2026},
  publisher = {<REPOSITORY / ARCHIVE>},
  doi       = {<DOI>},
  url       = {<URL>}
}
```

**License: TODO.** The data owner must choose and state a license (e.g. a Creative Commons license) and confirm that publication of IP-level network data is permitted by the hosting provider and applicable law.

**Contact / maintainers: TODO.**

**Version history**

| Version | Date | Notes |
|---|---|---|
| 1.0 | TODO | Initial documentation of the 427,807-row tabular file. |
| 2.0 | 2026-12-07 | Cleaned, de-duplicated, source-IP reconstructed, classified (label group / kill-chain stage / binary attack), internationally enriched (geo/ASN), and merged with attack-chain and external-stage context. 406,079 rows × 57 columns. |

---

## 16. Ringkasan Bahasa Indonesia

**Tujuan.** Dataset event-level trafik internet tak-diminta dari platform honeypot T-Pot, dibersihkan, diklasifikasikan, dan diperkaya agar layak dipakai untuk kajian berskala internasional.

**Ukuran.** 406.079 baris × 57 kolom; tersedia dalam `dataset_tpot_2.csv` (≈134 MiB) dan `dataset_tpot_2.parquet` (≈5,4 MiB), isinya identik.

**Sumber.** Gabungan ekspor tabular T-Pot (427.807 baris), log mentah `attack-chain` dan `logstash`, serta geolokasi IP via ip-api.com. Data utama Oktober–November 2026; log mentah Maret–Mei 2026 (periode berbeda, digabung berdasarkan `src_ip`).

**Pembersihan.** 21.606 duplikat dihapus; 67 IP RFC 1918 dan 55 baris Cowrie/Conpot dikeluarkan; 39.163 `src_ip` numerik direkonstruksi jadi IPv4 kanonik; 7 kolom konstan dibuang; timestamp diseragamkan ke UTC; sentinel `-1` pada port diubah jadi kosong.

**Klasifikasi.** `attack_label` (7 kelas), `label_group`, `attack_stage` (kill-chain 0–4), `attack_stage_rank`, `is_attack`, `attack_label_id` (lihat `label_mapping.csv`). Label bersifat **heuristik** (`event_type` menentukan ≈98,11% label).

**Skala internasional.** Cakupan geolokasi 100%: 93 negara, 6 benua, 431 ASN, 560 organisasi. Benua terbesar: Eropa 62,13%, Amerika Utara 23,63%, Asia 10,53%. Negara teratas: Prancis, Belanda, Amerika Serikat.

**Enrichment tambahan.** 11 kolom `chain_*` (78.534 baris cocok) dan 4 kolom `external_attack_stage*` (34.830 baris cocok), ditandai lewat `chain_matched` dan `external_stage_matched`. Karena periode log berbeda, ini hanya konteks deskriptif.

**Keterbatasan utama.** Label heuristik (bukan ground truth); kolom `ip_*` bersifat *look-ahead*; `fatt` hanya satu label; geo pihak ketiga bersifat perkiraan level kota dan banyak berupa hosting/VPN/Cloudflare; baris tidak independen (satu flow bisa beberapa baris); konsentrasi IP tinggi (top-10 = 31,67%); berisi IP publik nyata.

**Saran pakai.** Utamakan analisis deskriptif, deteksi scan, clustering/anomali, dan profiling geo/ASN. Gunakan pembagian **temporal** (contoh 70/30: 284.255/121.824) dan sebisa mungkin kelompokkan berdasarkan `src_ip`. Jangan klaim performa IDS umum atau atribusi pasti atas suatu IP/organisasi.

**Metadata.** Data dictionary lengkap ada di `data_dictionary.csv`; pemetaan label di `label_mapping.csv`. Bagian sitasi, lisensi, dan kontak masih **TODO** untuk dilengkapi pemilik data.
