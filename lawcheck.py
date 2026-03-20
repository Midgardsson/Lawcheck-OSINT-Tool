#!/usr/bin/env python3
"""
╔══════════════════════════════════════════════════════════════╗
║  lawcheck — Midgardsson OSINT Kit                           ║
║  EU Law Enforcement & Sanctions Intelligence                ║
║  Input:  person name                                        ║
║  Output: sanctions lists, wanted checks, PEP, corporate     ║
╚══════════════════════════════════════════════════════════════╝

Layers:
  1. OpenSanctions API    — 40+ sanctions lists simultaneously
  2. EU Sanctions API     — official EU consolidated list
  3. Interpol             — Red Notices public API
  4. Europol              — Most Wanted (via OpenSanctions)
  5. Hungarian Police     — wanted list scrape
  6. German BKA           — wanted list scrape
  7. Norwegian Politiet   — wanted list (Google dork)
  8. Wikidata             — public figures, PEP
  9. GLEIF                — global corporate connections (LEI)
 10. Brreg                — Norwegian company registry
 11. Konkursregisteret    — Norwegian bankruptcy quarantine
 12. Stortinget           — Norwegian parliament members

Usage:
    python3 lawcheck.py --name "John Doe"
    python3 lawcheck.py --name "John Doe" --json
"""

import asyncio
import argparse
import json
import sys
import time
import hashlib
import sqlite3
import pickle
from datetime import datetime
from dataclasses import dataclass, field

import httpx
import networkx as nx
from pyvis.network import Network
from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich import box

console = Console()
UA = "MidgardsonOSINT/2.0 (https://midgardsson.com) python-httpx"


# ═══════════════════════════════════════════════════════════════
# MODULE: CACHE
# ═══════════════════════════════════════════════════════════════

class OSINTCache:
    def __init__(self, db_path: str = "osint_cache.db"):
        self.db_path = db_path
        self._init_db()

    def _init_db(self):
        with sqlite3.connect(self.db_path) as con:
            con.execute("""CREATE TABLE IF NOT EXISTS cache (
                key TEXT PRIMARY KEY, data BLOB NOT NULL,
                cached_at INTEGER NOT NULL, ttl INTEGER NOT NULL, hits INTEGER DEFAULT 0
            )""")
            con.commit()

    def _key(self, ns: str, q: str) -> str:
        return hashlib.sha256(f"{ns}:{q.lower().strip()}".encode()).hexdigest()

    def get(self, ns: str, q: str):
        try:
            with sqlite3.connect(self.db_path) as con:
                row = con.execute("SELECT data, cached_at, ttl FROM cache WHERE key=?",
                                  (self._key(ns, q),)).fetchone()
                if row and time.time() - row[1] < row[2]:
                    con.execute("UPDATE cache SET hits=hits+1 WHERE key=?", (self._key(ns, q),))
                    return pickle.loads(row[0])
                elif row:
                    con.execute("DELETE FROM cache WHERE key=?", (self._key(ns, q),))
        except Exception:
            pass
        return None

    def set(self, ns: str, q: str, value, ttl: int = 86400):
        try:
            with sqlite3.connect(self.db_path) as con:
                con.execute("INSERT OR REPLACE INTO cache (key,data,cached_at,ttl) VALUES (?,?,?,?)",
                            (self._key(ns, q), pickle.dumps(value), int(time.time()), ttl))
                con.commit()
        except Exception:
            pass

_cache = OSINTCache()


# ═══════════════════════════════════════════════════════════════
# MODULE: GRAPH
# ═══════════════════════════════════════════════════════════════

class OSINTGraph:
    NODE_COLORS = {
        "person":  "#ff6b9d", "email": "#ff9f43", "finding": "#ff6b6b",
        "domain":  "#feca57", "social": "#0abde3", "entity": "#10ac84",
    }

    def __init__(self):
        self.G = nx.DiGraph()

    def add_node(self, node_id: str, label: str, node_type: str):
        self.G.add_node(node_id, label=label, type=node_type,
                        color=self.NODE_COLORS.get(node_type, "#888"))

    def add_edge(self, src: str, dst: str, label: str = ""):
        if src in self.G and dst in self.G:
            self.G.add_edge(src, dst, label=label)

    def export_html(self, path: str):
        net = Network(height="800px", width="100%", bgcolor="#1a1a2e",
                      font_color="white", directed=True)
        net.from_nx(self.G)
        for node in net.nodes:
            node["title"] = f"{node.get('type','')}: {node.get('label','')}"
            node["size"]  = {"person": 35, "entity": 30, "finding": 20}.get(node.get("type",""), 15)
        net.set_options("""{"physics":{"forceAtlas2Based":{"gravitationalConstant":-50,
            "centralGravity":0.01,"springLength":100},"solver":"forceAtlas2Based",
            "stabilization":{"iterations":150}},"interaction":{"navigationButtons":true}}""")
        html = net.generate_html()
        header = f"""<div style="position:fixed;top:10px;left:10px;background:#1a1a2e;
            color:#ff6b9d;padding:8px 14px;border-radius:6px;font-family:monospace;
            font-size:13px;z-index:999;border:1px solid #ff6b9d">
            ⬡ lawcheck — Midgardsson OSINT &nbsp;|&nbsp;
            <span style="color:#aaa">{datetime.now().strftime('%Y-%m-%d %H:%M')}</span></div>"""
        html = html.replace("<body>", f"<body>{header}")
        with open(path, "w", encoding="utf-8") as f:
            f.write(html)


# ═══════════════════════════════════════════════════════════════
# MODULE: CONFIG
# ═══════════════════════════════════════════════════════════════

@dataclass
class SearchConfig:
    opensanctions_api_key: str = ""

    @classmethod
    def from_file(cls, path: str = "osint_config.json"):
        import os
        cfg = cls()
        if os.path.exists(path):
            try:
                with open(path) as f:
                    data = json.load(f)
                cfg.opensanctions_api_key = data.get("opensanctions_api_key", "")
            except Exception:
                pass
        return cfg


# ═══════════════════════════════════════════════════════════════
# MODULE: RESULT DATACLASS
# ═══════════════════════════════════════════════════════════════

@dataclass
class LawEnforcementResult:
    """EU law enforcement and sanctions search results."""
    name_queried:      str  = ""

    # Sanctions lists
    opensanctions:     list = field(default_factory=list)
    eu_sanctions:      list = field(default_factory=list)

    # Wanted lists
    interpol:          list = field(default_factory=list)
    europol:           list = field(default_factory=list)
    hungarian_police:  list = field(default_factory=list)
    bka_germany:       list = field(default_factory=list)
    politiet_norway:   list = field(default_factory=list)

    # PEP / public figures
    wikidata:          list = field(default_factory=list)

    # Corporate connections
    gleif:             list = field(default_factory=list)
    brreg:             list = field(default_factory=list)

    # Norwegian extended layers
    konkursregisteret: list = field(default_factory=list)
    stortinget:        list = field(default_factory=list)

    # Aggregated flags
    is_sanctioned: bool = False
    is_wanted:     bool = False
    is_pep:        bool = False
    has_corporate: bool = False
    has_konkurs:   bool = False
    alert_level:   str  = "NONE"   # NONE / LOW / MEDIUM / HIGH / CRITICAL


# ═══════════════════════════════════════════════════════════════
# SCANNERS
# ═══════════════════════════════════════════════════════════════

async def scan_opensanctions(name: str, graph: OSINTGraph, cfg: SearchConfig = None) -> list:
    """OpenSanctions API — 40+ sanctions and wanted lists at once."""
    cached = _cache.get("sanctions", f"opensanctions:{name}")
    if cached is not None:
        return cached

    api_key = (cfg.opensanctions_api_key if cfg else "") or ""
    if not api_key:
        return []

    results = []
    try:
        payload = {"queries": {"q": {"schema": "Person", "properties": {"name": [name]}}}}
        async with httpx.AsyncClient(timeout=15) as cl:
            r = await cl.post(
                "https://api.opensanctions.org/match/default",
                json=payload,
                headers={"Authorization": f"ApiKey {api_key}", "Content-Type": "application/json"},
            )
            if r.status_code == 200:
                data = r.json()
                for entity in data.get("responses", {}).get("q", {}).get("results", []):
                    props    = entity.get("properties", {})
                    datasets = entity.get("datasets", [])
                    topics   = entity.get("topics", [])
                    score    = entity.get("score", 0)
                    if score < 0.5:
                        continue
                    entry = {
                        "id":             entity.get("id", ""),
                        "name":           entity.get("caption", name),
                        "aliases":        props.get("alias", [])[:5],
                        "birth_date":     ", ".join(props.get("birthDate", [])),
                        "nationality":    ", ".join(props.get("nationality", [])),
                        "classification": ", ".join(props.get("classification", [])),
                        "datasets":       datasets,
                        "score":          score,
                        "topics":         topics,
                        "url":            f"https://www.opensanctions.org/entities/{entity.get('id','')}",
                    }
                    results.append(entry)
                    nid   = f"sanctions:{entity.get('id','')}"
                    label = f"⚠ {entry['name'][:30]}"
                    graph.add_node(nid, label, "finding")
                    graph.add_edge("target", nid, f"opensanctions: {', '.join(topics[:2]) or ', '.join(datasets[:2])}")

            _cache.set("sanctions", f"opensanctions:{name}", results, ttl=3600)
    except Exception as e:
        console.print(f"[dim yellow]OpenSanctions: {e}[/]")

    return results


async def scan_eu_sanctions(name: str) -> list:
    """EU Official Sanctions List API."""
    cached = _cache.get("sanctions", f"eu:{name}")
    if cached is not None:
        return cached

    results = []
    try:
        async with httpx.AsyncClient(timeout=15) as cl:
            r = await cl.get(
                "https://webgate.ec.europa.eu/fsd/fsf/api/v1/search",
                params={"nameToSearch": name, "lang": "en", "typeSearch": "a"},
                headers={"Accept": "application/json"},
            )
            if r.status_code == 200:
                data = r.json()
                for entity in data.get("results", []):
                    results.append({
                        "name":        entity.get("nameAlias", [{}])[0].get("wholeName", name) if entity.get("nameAlias") else name,
                        "birth_date":  entity.get("birthdate", ""),
                        "nationality": entity.get("citizenship", ""),
                        "regulation":  entity.get("regulation", {}).get("regulationType", ""),
                        "subject":     entity.get("subjectType", {}).get("code", ""),
                    })
            _cache.set("sanctions", f"eu:{name}", results, ttl=3600)
    except Exception:
        pass

    return results


async def scan_interpol(name: str, graph: OSINTGraph) -> list:
    """Interpol Red Notices public API."""
    cached = _cache.get("law", f"interpol:{name}")
    if cached is not None:
        return cached

    results = []
    try:
        parts  = name.split()
        params = {"limit": 10, "page": 1}
        if len(parts) >= 2:
            params["forename"] = parts[0]
            params["name"]     = parts[-1]
        else:
            params["name"] = name

        async with httpx.AsyncClient(timeout=15,
            headers={"User-Agent": "Mozilla/5.0", "Accept": "application/json"}) as cl:
            r = await cl.get("https://ws-public.interpol.int/notices/v1/red", params=params)
            if r.status_code == 200:
                data = r.json()
                for notice in data.get("_embedded", {}).get("notices", []):
                    entry = {
                        "name":        f"{notice.get('forename','')} {notice.get('name','')}".strip(),
                        "nationality": ", ".join(notice.get("nationalities", [])),
                        "birth_year":  notice.get("date_of_birth", "")[:4],
                        "charges":     notice.get("arrest_warrants", [{}])[0].get("charge", "") if notice.get("arrest_warrants") else "",
                        "url":         notice.get("_links", {}).get("self", {}).get("href", ""),
                        "image":       notice.get("_links", {}).get("thumbnail", {}).get("href", ""),
                    }
                    results.append(entry)
                    nid = f"interpol:{entry['name']}"
                    graph.add_node(nid, f"🚨 INTERPOL: {entry['name']}", "finding")
                    graph.add_edge("target", nid, "interpol red notice")

            _cache.set("law", f"interpol:{name}", results, ttl=3600)
    except Exception as e:
        console.print(f"[dim yellow]Interpol: {e}[/]")

    return results


async def scan_europol(name: str, opensanctions_results: list = None) -> list:
    """Europol Most Wanted — filtered from OpenSanctions eu_europol_wanted dataset."""
    cached = _cache.get("law", f"europol:{name}")
    if cached is not None:
        return cached

    results = []

    if opensanctions_results:
        for item in opensanctions_results:
            datasets = item.get("datasets", [])
            if any("europol" in d.lower() for d in datasets):
                results.append({
                    "name":        item.get("name", name),
                    "nationality": item.get("nationality", ""),
                    "description": f"Europol dataset: {', '.join(d for d in datasets if 'europol' in d.lower())}",
                    "url":         item.get("url", ""),
                    "source":      "OpenSanctions/Europol",
                })

    _cache.set("law", f"europol:{name}", results, ttl=3600)
    return results


async def scan_hungarian_police(name: str) -> list:
    """Hungarian Police wanted persons database — warrant + missing persons scrape."""
    cached = _cache.get("law", f"hu_police:{name}")
    if cached is not None:
        return cached

    results = []
    try:
        async with httpx.AsyncClient(timeout=15, follow_redirects=True,
            headers={"User-Agent": "Mozilla/5.0", "Accept-Language": "hu-HU,hu;q=0.9"}) as cl:

            for endpoint in [
                "https://www.police.hu/hu/koral/elfogatoparancsok",
                "https://www.police.hu/hu/koral/eltunt-szemelyek",
            ]:
                try:
                    r = await cl.get(endpoint, params={"q": name})
                    if r.status_code == 200 and name.lower().split()[0][:4] in r.text.lower():
                        results.append({
                            "name":        name,
                            "description": "Possible match on Hungarian Police wanted/missing list",
                            "url":         endpoint,
                            "source":      "police.hu",
                        })
                        break
                except Exception:
                    pass

        _cache.set("law", f"hu_police:{name}", results, ttl=3600)
    except Exception as e:
        console.print(f"[dim yellow]Hungarian Police: {e}[/]")

    return results


async def scan_bka(name: str) -> list:
    """German BKA (Bundeskriminalamt) — wanted list scrape."""
    cached = _cache.get("law", f"bka:{name}")
    if cached is not None:
        return cached

    results = []
    try:
        async with httpx.AsyncClient(timeout=15, follow_redirects=True,
            headers={"User-Agent": "Mozilla/5.0"}) as cl:
            r = await cl.get(
                "https://www.bka.de/SiteGlobals/Forms/Suche/gesuchtePersonen/gesuchtePersonenSuche_formular.html",
                params={"input_": name},
            )
            if r.status_code == 200:
                name_parts = name.lower().split()
                if any(p in r.text.lower() for p in name_parts if len(p) > 3):
                    results.append({
                        "name":        name,
                        "description": "Possible match on BKA wanted persons list",
                        "url":         "https://www.bka.de/DE/IhreSicherheit/GesuchtePersonen/gesuchtePersonen_node.html",
                        "source":      "bka.de",
                    })

        _cache.set("law", f"bka:{name}", results, ttl=3600)
    except Exception as e:
        console.print(f"[dim yellow]BKA: {e}[/]")

    return results


async def scan_politiet_norway(name: str, graph: OSINTGraph) -> list:
    """Norwegian Politiet — no public search API; Google dork site:politiet.no."""
    cached = _cache.get("law", f"politiet:{name}")
    if cached is not None:
        return cached

    results = []
    try:
        async with httpx.AsyncClient(timeout=10) as cl:
            try:
                from ddgs import DDGS
            except ImportError:
                from duckduckgo_search import DDGS
            with DDGS() as d:
                hits = list(d.text(f'"{name}" site:politiet.no', max_results=5))
                for h in hits:
                    if name.lower().split()[0].lower() in h.get("title","").lower() + h.get("body","").lower():
                        entry = {
                            "name":        name,
                            "description": "politiet.no result",
                            "url":         h.get("href",""),
                            "title":       h.get("title",""),
                            "source":      "politiet.no (dork)",
                        }
                        results.append(entry)
                        nid = f"politiet:{name}"
                        graph.add_node(nid, f"Politiet: {name}", "finding")
                        graph.add_edge("target", nid, "politiet.no result")

        _cache.set("law", f"politiet:{name}", results, ttl=3600)
    except Exception as e:
        console.print(f"[dim yellow]Politiet: {e}[/]")

    return results


async def scan_wikidata(name: str, graph: OSINTGraph) -> list:
    """Wikidata — public figures, PEP (Politically Exposed Persons)."""
    cached = _cache.get("search", f"wikidata:{name}")
    if cached is not None:
        return cached

    results = []
    try:
        async with httpx.AsyncClient(timeout=15) as cl:
            r = await cl.get(
                "https://www.wikidata.org/w/api.php",
                params={
                    "action": "wbsearchentities",
                    "search": name,
                    "language": "en",
                    "type": "item",
                    "limit": 5,
                    "format": "json",
                },
                headers={"User-Agent": UA},
            )
            if r.status_code == 200:
                data = r.json()
                for item in data.get("search", []):
                    desc = item.get("description", "").lower()
                    pep_keywords = ["politician", "minister", "president", "director", "executive",
                                    "member of parliament", "senator", "official", "ambassador",
                                    "judge", "general", "admiral", "governor", "mayor"]
                    if any(kw in desc for kw in pep_keywords):
                        entry = {
                            "name":        item.get("label", name),
                            "description": item.get("description", ""),
                            "url":         f"https://www.wikidata.org/wiki/{item.get('id','')}",
                            "id":          item.get("id", ""),
                        }
                        results.append(entry)
                        nid = f"wikidata:{item.get('id','')}"
                        graph.add_node(nid, f"PEP: {entry['name'][:30]}", "social")
                        graph.add_edge("target", nid, f"public figure: {entry['description'][:40]}")

        _cache.set("search", f"wikidata:{name}", results, ttl=86400)
    except Exception as e:
        console.print(f"[dim yellow]Wikidata: {e}[/]")

    return results


async def scan_gleif(name: str, graph: OSINTGraph) -> list:
    """GLEIF — Global LEI Foundation: corporate connections worldwide."""
    cached = _cache.get("search", f"gleif:{name}")
    if cached is not None:
        return cached

    results = []
    try:
        async with httpx.AsyncClient(timeout=15,
            headers={"Accept": "application/json", "User-Agent": UA}) as cl:
            r = await cl.get(
                "https://api.gleif.org/api/v1/fuzzycompletions",
                params={"field": "entity.legalName", "q": name},
            )
            if r.status_code == 200:
                data = r.json()
                for item in data.get("data", [])[:5]:
                    attrs = item.get("attributes", {})
                    entry = {
                        "name":    attrs.get("value", ""),
                        "lei":     "",
                        "country": "",
                        "status":  "",
                    }
                    results.append(entry)

            r2 = await cl.get(
                "https://api.gleif.org/api/v1/lei-records",
                params={"filter[entity.legalName]": name, "page[size]": 5},
            )
            if r2.status_code == 200:
                data2 = r2.json()
                for item in data2.get("data", []):
                    attrs = item.get("attributes", {})
                    entity_data = attrs.get("entity", {})
                    entry = {
                        "name":    entity_data.get("legalName", {}).get("name", ""),
                        "lei":     attrs.get("lei", ""),
                        "country": entity_data.get("legalAddress", {}).get("country", ""),
                        "status":  attrs.get("registration", {}).get("status", ""),
                    }
                    if entry["name"]:
                        results.append(entry)
                        cnid = f"company:lei:{entry['lei']}"
                        graph.add_node(cnid, entry["name"][:30], "entity")
                        graph.add_edge("target", cnid, f"LEI: {entry['lei']}")

        # Deduplicate by LEI
        seen_leis = set()
        deduped = []
        for r in results:
            lei = r.get("lei","")
            if lei and lei in seen_leis:
                continue
            seen_leis.add(lei)
            deduped.append(r)
        results = deduped

        _cache.set("search", f"gleif:{name}", results, ttl=86400)
    except Exception as e:
        console.print(f"[dim yellow]GLEIF: {e}[/]")

    return results


async def scan_brreg(name: str, graph: OSINTGraph) -> list:
    """Brønnøysund (Brreg.no) — Norwegian company registry, free REST API.
    Searches corporate roles linked to name (styreleder, daglig leder, etc.)"""
    cached = _cache.get("search", f"brreg:{name}")
    if cached is not None:
        return cached

    results = []
    try:
        async with httpx.AsyncClient(timeout=15,
            headers={"Accept": "application/json", "User-Agent": UA}) as cl:
            r = await cl.get(
                "https://data.brreg.no/enhetsregisteret/api/roller/person/search",
                params={"navn": name.upper(), "size": 10},
            )
            if r.status_code != 200:
                return []

            data = r.json()
            for item in data.get("_embedded", {}).get("rollegrupper", [])[:10]:
                enhet = item.get("enhet", {})
                for rolle in item.get("roller", []):
                    person = rolle.get("person", {})
                    navn   = person.get("navn", {})
                    full_name = f"{navn.get('fornavn','')} {navn.get('etternavn','')}".strip()
                    entry = {
                        "name":     full_name,
                        "role":     rolle.get("type", {}).get("beskrivelse", ""),
                        "company":  enhet.get("navn", ""),
                        "org_nr":   str(enhet.get("organisasjonsnummer", "")),
                        "org_form": enhet.get("organisasjonsform", {}).get("kode", ""),
                        "active":   not rolle.get("fratraadt", False),
                        "url":      f"https://www.brreg.no/lookup?q={enhet.get('organisasjonsnummer','')}",
                    }
                    results.append(entry)
                    cnid = f"company:{entry['company'][:30]}"
                    graph.add_node(cnid, entry["company"][:30], "domain")
                    graph.add_edge("target", cnid,
                        f"{entry['role']} @ NO" + ("" if entry["active"] else " [inactive]"))

        _cache.set("search", f"brreg:{name}", results, ttl=86400)
    except Exception as e:
        console.print(f"[dim yellow]Brreg: {e}[/]")

    return results


async def scan_konkursregisteret(name: str, graph: OSINTGraph) -> list:
    """Brønnøysund Konkursregisteret — bankruptcy quarantine list.
    If listed, the person cannot found a company in Norway.
    API: data.brreg.no/konkursregisteret — free, public."""
    cached = _cache.get("search", f"konkurs:{name}")
    if cached is not None:
        return cached

    results = []
    try:
        async with httpx.AsyncClient(timeout=15,
            headers={"Accept": "application/json", "User-Agent": UA}) as cl:
            r = await cl.get(
                "https://data.brreg.no/konkursregisteret/api/kunngjoeringer",
                params={"navn": name.upper(), "size": 10, "type": "KONKURSKARANTENE"},
            )
            if r.status_code == 200:
                data = r.json()
                for item in data.get("_embedded", {}).get("kunngjoeringer", []):
                    debitor = item.get("debitor", {})
                    entry = {
                        "name":             debitor.get("navn", ""),
                        "birth_year":       debitor.get("fodselsaar", ""),
                        "municipality":     debitor.get("forretningskommune", ""),
                        "quarantine_start": item.get("karanteneStartDato", ""),
                        "quarantine_end":   item.get("karanteneSluттDato", ""),
                        "case_nr":          item.get("saksnummer", ""),
                        "url":              f"https://w3.brreg.no/konkursregisteret/sok/detaljer.xhtml?saksnummer={item.get('saksnummer','')}",
                    }
                    results.append(entry)
                    graph.add_node(f"konkurs:{entry['case_nr']}", f"Bankruptcy quarantine: {entry['name']}", "finding")
                    graph.add_edge("target", f"konkurs:{entry['case_nr']}", "bankruptcy quarantine")

        _cache.set("search", f"konkurs:{name}", results, ttl=86400)
    except Exception as e:
        console.print(f"[dim yellow]Konkursregisteret: {e}[/]")

    return results


async def scan_stortinget(name: str, graph: OSINTGraph) -> list:
    """Stortinget API — Norwegian parliamentary membership, committee roles.
    Public REST API, no key needed. Only relevant for Norwegian PEPs."""
    cached = _cache.get("search", f"stortinget:{name}")
    if cached is not None:
        return cached

    results = []
    try:
        async with httpx.AsyncClient(timeout=15,
            headers={"Accept": "application/json", "User-Agent": UA}) as cl:
            r = await cl.get("https://data.stortinget.no/eksport/representanter",
                             params={"format": "json"})
            if r.status_code == 200:
                data       = r.json()
                name_lower = name.lower()
                rep_root   = data
                if isinstance(data, dict):
                    rep_root = data.get("representanter_liste") or data.get("representanter") or data
                if isinstance(rep_root, dict):
                    reps = rep_root.get("representanter") or rep_root.get("representant") or []
                elif isinstance(rep_root, list):
                    reps = rep_root
                else:
                    reps = []
                for rep in reps:
                    if not isinstance(rep, dict):
                        continue
                    fornavn   = rep.get("fornavn") or rep.get("forste_navn") or ""
                    etternavn = rep.get("etternavn") or rep.get("siste_navn") or ""
                    full = f"{fornavn} {etternavn}".strip()
                    if not full or name_lower not in full.lower():
                        continue
                    parti  = rep.get("parti") or {}
                    fylke  = rep.get("fylke") or {}
                    periode = rep.get("stortingsperiode") or {}
                    entry = {
                        "name":   full,
                        "party":  (parti.get("navn") or parti.get("name") or "") if isinstance(parti, dict) else str(parti),
                        "county": (fylke.get("navn") or fylke.get("name") or "") if isinstance(fylke, dict) else str(fylke),
                        "period": (periode.get("id") or "") if isinstance(periode, dict) else str(periode),
                        "id":     rep.get("id", ""),
                        "url":    f"https://www.stortinget.no/no/Stortinget-og-demokratiet/Representantene/Representantfordeling/representant/?perid={rep.get('id','')}",
                    }
                    results.append(entry)
                    nid = f"stortinget:{entry['id']}"
                    graph.add_node(nid, f"Stortinget: {full}", "social")
                    graph.add_edge("target", nid, f"MP ({entry['party']})")

        _cache.set("search", f"stortinget:{name}", results, ttl=86400)
    except Exception as e:
        console.print(f"[dim yellow]Stortinget: {e}[/]")

    return results


# ═══════════════════════════════════════════════════════════════
# ORCHESTRATOR
# ═══════════════════════════════════════════════════════════════

async def run_law_enforcement(name: str, graph: OSINTGraph, cfg: SearchConfig = None) -> LawEnforcementResult:
    """Run all EU law enforcement + sanctions layers."""
    r = LawEnforcementResult(name_queried=name)

    from rich.progress import Progress, SpinnerColumn, TextColumn

    opensanctions_result = []
    checks_phase1 = [
        ("OpenSanctions (40+ lists)", lambda: scan_opensanctions(name, graph, cfg)),
        ("EU Sanctions API",          lambda: scan_eu_sanctions(name)),
        ("Interpol Red Notices",      lambda: scan_interpol(name, graph)),
    ]
    checks_phase2 = [
        ("Europol Most Wanted",       lambda: scan_europol(name, opensanctions_result)),
        ("Hungarian Police",          lambda: scan_hungarian_police(name)),
        ("German BKA",                lambda: scan_bka(name)),
        ("Norwegian Politiet",        lambda: scan_politiet_norway(name, graph)),
        ("Wikidata PEP",              lambda: scan_wikidata(name, graph)),
        ("GLEIF (LEI)",               lambda: scan_gleif(name, graph)),
        ("Brreg (Norway)",            lambda: scan_brreg(name, graph)),
        ("Konkursregisteret (NO)",    lambda: scan_konkursregisteret(name, graph)),
        ("Stortinget (NO parliament)",lambda: scan_stortinget(name, graph)),
    ]

    with Progress(SpinnerColumn(), TextColumn("[cyan]{task.description}"),
                  console=console) as progress:
        task = progress.add_task("", total=len(checks_phase1) + len(checks_phase2))
        results = []
        for check_name, fn in checks_phase1:
            progress.update(task, description=f"{check_name}...")
            try:
                res = await fn()
                results.append(res)
            except Exception:
                results.append([])
            progress.advance(task)

        opensanctions_result = results[0] if results else []

        for check_name, fn in checks_phase2:
            progress.update(task, description=f"{check_name}...")
            try:
                res = await fn()
                results.append(res)
            except Exception:
                results.append([])
            progress.advance(task)

    (r.opensanctions, r.eu_sanctions, r.interpol, r.europol,
     r.hungarian_police, r.bka_germany, r.politiet_norway,
     r.wikidata, r.gleif, r.brreg,
     r.konkursregisteret, r.stortinget) = results

    SANCTION_TOPICS = {"sanction", "debarment", "crime", "wanted", "terrorism", "freeze"}
    r.is_sanctioned = (
        bool(r.eu_sanctions) or
        any(
            any(t in SANCTION_TOPICS for t in (item.get("topics") or []))
            or any(d for d in (item.get("datasets") or [])
                   if not any(x in d for x in ("wikidata","everypolitician","wd_","ann_pep","cia_")))
            for item in r.opensanctions
        )
    )
    r.is_wanted     = bool(r.interpol or r.europol or r.hungarian_police or r.bka_germany or r.politiet_norway)
    r.is_pep        = bool(r.wikidata or r.stortinget)
    r.has_corporate = bool(r.gleif or r.brreg)
    r.has_konkurs   = bool(r.konkursregisteret)

    if r.is_sanctioned or r.is_wanted:
        r.alert_level = "CRITICAL"
    elif r.is_pep:
        r.alert_level = "HIGH"
    elif r.has_konkurs:
        r.alert_level = "MEDIUM"
    elif r.has_corporate:
        r.alert_level = "MEDIUM"
    else:
        r.alert_level = "LOW"

    return r


# ═══════════════════════════════════════════════════════════════
# OUTPUT
# ═══════════════════════════════════════════════════════════════

def print_results(r: LawEnforcementResult):
    console.print()

    alert_colors = {
        "CRITICAL": "red bold", "HIGH": "red",
        "MEDIUM":   "yellow",   "LOW":  "dim", "NONE": "dim",
    }
    color = alert_colors.get(r.alert_level, "dim")
    console.rule(f"[{color}]⚑ EU Law Enforcement & Sanctions — {r.name_queried} — {r.alert_level}[/]")

    for label, data, clr in [
        ("OpenSanctions", r.opensanctions, "red"),
        ("EU Sanctions",  r.eu_sanctions,  "red"),
    ]:
        if data:
            console.print(f"  [{clr}]⚠ {label}: {len(data)} match(es)[/]")
            for item in data[:3]:
                console.print(f"    [bold]{item.get('name','')}[/]  "
                               f"[dim]{item.get('nationality','')}  {item.get('birth_date','')}[/]")
                if item.get("datasets"):
                    console.print(f"    Lists: [dim]{', '.join(item['datasets'][:4])}[/]")
                if item.get("url"):
                    console.print(f"    [cyan]{item['url']}[/]")
        else:
            console.print(f"  [dim]— {label}: not listed[/]")

    console.print()
    for label, data, clr in [
        ("Interpol Red Notice",   r.interpol,        "red bold"),
        ("Europol Most Wanted",   r.europol,          "red"),
        ("Hungarian Police",      r.hungarian_police, "yellow"),
        ("German BKA",            r.bka_germany,      "yellow"),
        ("Norwegian Politiet",    r.politiet_norway,  "yellow"),
    ]:
        if data:
            console.print(f"  [{clr}]🚨 {label}: {len(data)} match(es)[/]")
            for item in data[:2]:
                console.print(f"    [bold]{item.get('name','')}[/]  "
                               f"[dim]{item.get('nationality','')} {item.get('birth_year','')}[/]")
                if item.get("charges"):
                    console.print(f"    Charges: [red]{item['charges'][:100]}[/]")
                if item.get("url"):
                    console.print(f"    [cyan]{item['url'][:80]}[/]")
        else:
            console.print(f"  [dim]— {label}: not wanted[/]")

    console.print()
    if r.wikidata:
        console.print(f"  [yellow]◈ Public figure / PEP:[/]")
        for item in r.wikidata[:3]:
            console.print(f"    [bold]{item['name']}[/]  [dim]{item['description'][:80]}[/]")
            console.print(f"    [cyan]{item['url']}[/]")
    else:
        console.print(f"  [dim]— Wikidata: no known public figure[/]")

    console.print()
    if r.gleif:
        console.print(f"  [cyan]◈ GLEIF LEI ({len(r.gleif)} companies):[/]")
        gt = Table("Company", "LEI", "Country", "Status", box=box.SIMPLE, border_style="dim")
        for item in r.gleif[:6]:
            status_clr = "green" if item.get("status") == "ACTIVE" else "dim"
            gt.add_row(item["name"][:40], item["lei"], item["country"],
                       f"[{status_clr}]{item.get('status','?')}[/]")
        console.print(gt)
    else:
        console.print(f"  [dim]— GLEIF: no LEI record[/]")

    if r.brreg:
        console.print(f"  [cyan]◈ Norwegian Brreg ({len(r.brreg)} roles):[/]")
        bt = Table("Company", "Role", "Org.nr", "Active", box=box.SIMPLE, border_style="dim")
        for item in r.brreg[:8]:
            active = "[green]yes[/]" if item.get("active") else "[dim]no[/]"
            bt.add_row(item["company"][:35], item["role"][:20], item["org_nr"], active)
        console.print(bt)
    else:
        console.print(f"  [dim]— Brreg: no Norwegian corporate connection[/]")

    if r.konkursregisteret:
        console.print(f"  [red bold]◈ ⚠ BANKRUPTCY QUARANTINE ({len(r.konkursregisteret)} hit(s)):[/]")
        kt = Table("Name", "Quarantine start", "Quarantine end", "Case nr", box=box.SIMPLE, border_style="red")
        for item in r.konkursregisteret[:5]:
            kt.add_row(item.get("name",""), item.get("quarantine_start",""),
                       item.get("quarantine_end",""), item.get("case_nr",""))
        console.print(kt)
    else:
        console.print(f"  [dim]— Konkursregisteret: no quarantine entry[/]")

    if r.stortinget:
        console.print(f"  [yellow]◈ Stortinget — Norwegian MP ({len(r.stortinget)} record(s)):[/]")
        st = Table("Name", "Party", "County", "Period", box=box.SIMPLE, border_style="dim")
        for item in r.stortinget[:5]:
            st.add_row(item.get("name",""), item.get("party",""),
                       item.get("county",""), item.get("period",""))
        console.print(st)
    else:
        console.print(f"  [dim]— Stortinget: not a parliament member[/]")

    console.print()


# ═══════════════════════════════════════════════════════════════
# ENTRY POINT
# ═══════════════════════════════════════════════════════════════

def main():
    parser = argparse.ArgumentParser(description="lawcheck — Midgardsson Law Enforcement & Sanctions OSINT")
    parser.add_argument("--name",   required=True, help="Full name to check")
    parser.add_argument("--output", default="lawcheck_report", help="Output filename prefix")
    parser.add_argument("--json",   action="store_true", help="JSON export")
    parser.add_argument("--graph",  action="store_true", help="Export relationship graph HTML")
    args = parser.parse_args()

    console.print(Panel(
        "[bold red]⬡ lawcheck — Midgardsson OSINT Kit[/]\n"
        "[dim]EU Law Enforcement & Sanctions Intelligence[/]\n"
        "[dim]For authorised research only.[/]",
        border_style="red"
    ))
    console.print(f"Target: [bold]{args.name}[/]")
    console.print()

    cfg   = SearchConfig.from_file()
    graph = OSINTGraph()
    graph.add_node("target", args.name, "person")

    result = asyncio.run(run_law_enforcement(args.name, graph, cfg))
    print_results(result)

    if args.graph:
        graph_path = f"{args.output}_graph.html"
        graph.export_html(graph_path)
        console.print(f"[dim]⬡ Graph saved: {graph_path}[/]")

    if args.json:
        import dataclasses
        from datetime import datetime as _dt
        json_path = f"{args.output}.json"
        report = {
            "_meta": {
                "tool":      "lawcheck — Midgardsson OSINT Kit",
                "generated": _dt.utcnow().isoformat() + "Z",
                "query":     {"name": args.name},
            },
            "law_enforcement": dataclasses.asdict(result),
        }
        with open(json_path, "w", encoding="utf-8") as f:
            json.dump(report, f, ensure_ascii=False, indent=2, default=str)
        console.print(f"[dim]⬡ JSON saved: {json_path}[/]")

    console.print()
    console.rule("[dim]Midgardsson Intelligence — For authorised research only.[/]")


if __name__ == "__main__":
    main()
