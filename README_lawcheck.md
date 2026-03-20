# ⚑ lawcheck — EU Law Enforcement & Sanctions Intelligence

**Name-based sanctions screening, wanted list checks, PEP identification, and Norwegian corporate intelligence**

Part of the [Midgardsson OSINT Kit](https://github.com/Midgardsson). Runs a name against 12 layers of law enforcement, sanctions, and corporate data sources in parallel — from Interpol Red Notices to the Norwegian bankruptcy quarantine register.

---

## Repository structure

```
lawcheck/
├── lawcheck.py          # Main CLI tool
├── osint_config.json    # API keys (create from template below)
└── osint_cache.db       # SQLite cache (auto-created)
```

---

## lawcheck.py — CLI tool

### Requirements

```bash
pip install httpx rich pyvis networkx ddgs
```

Python 3.10+ required.

### Usage

```bash
python3 lawcheck.py --name "John Doe"
python3 lawcheck.py --name "John Doe" --json
python3 lawcheck.py --name "John Doe" --graph
```

### Data sources

| Layer | Source | API | Key needed |
|-------|--------|-----|-----------|
| 1 | OpenSanctions | api.opensanctions.org/match | Yes (`opensanctions_api_key`) |
| 2 | EU Sanctions | webgate.ec.europa.eu/fsd/fsf | No |
| 3 | Interpol Red Notices | ws-public.interpol.int/notices/v1/red | No |
| 4 | Europol Most Wanted | via OpenSanctions eu_europol_wanted | Inherits from layer 1 |
| 5 | Hungarian Police | police.hu scrape | No |
| 6 | German BKA | bka.de scrape | No |
| 7 | Norwegian Politiet | DDG dork site:politiet.no | No |
| 8 | Wikidata PEP | wikidata.org API | No |
| 9 | GLEIF | api.gleif.org | No |
| 10 | Brreg (Norway) | data.brreg.no/enhetsregisteret | No |
| 11 | Konkursregisteret | data.brreg.no/konkursregisteret | No |
| 12 | Stortinget | data.stortinget.no | No |

All layers run in parallel (two phases — OpenSanctions first, then the rest with OpenSanctions results passed to the Europol filter).

### Alert levels

| Level | Condition |
|-------|-----------|
| CRITICAL | Sanctioned or on a wanted list |
| HIGH | Known public figure / PEP |
| MEDIUM | Bankruptcy quarantine or corporate connection found |
| LOW | No significant findings |

### Output

Terminal output via `rich`: sanctions hits in red, wanted list matches with 🚨, PEP in yellow, GLEIF and Brreg corporate data in tables. Konkursregisteret entries rendered separately with quarantine dates and case numbers.

Optional HTML relationship graph (`--graph`) built with `pyvis` + `networkx`.

### Cache

Results cached in `osint_cache.db` (SQLite). Sanctions and law enforcement results use a 1h TTL; registry data (Brreg, GLEIF, Stortinget) uses 24h TTL.

### Configuration

Create `osint_config.json` in the same directory:

```json
{
  "opensanctions_api_key": ""
}
```

OpenSanctions is the only paid layer. All other sources are free public APIs or scrapes.

---

## License

Code: MIT  
Data sources: OpenSanctions (API key, see opensanctions.org/api), EU Sanctions (public), Interpol (public API), Brreg/Konkursregisteret/Stortinget (NLOD 2.0)
