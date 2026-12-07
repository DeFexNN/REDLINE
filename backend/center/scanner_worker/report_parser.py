"""Translate native tool evidence into display data; never run a probe."""

import json
import re


def sqlmap_findings(text):
    findings, current = [], None
    parameter, place, url, dbms = "", "", "", ""
    for line in text.splitlines():
        clean = line.strip()
        target = re.search(r"testing URL '([^']+)'", clean)
        if target:
            url = target.group(1)
        match = re.match(r"Parameter:\s*(.*?)\s*\(([^)]+)\)\s*$", clean)
        if match:
            if current and current.get("title"):
                findings.append(current)
            current = None
            parameter, place = match.groups()
        elif clean.startswith("Type:") and parameter:
            if current and current.get("title"):
                findings.append(current)
            current = {
                "parameter": parameter[:200],
                "place": place[:50],
                "url": url[:1024],
                "type": clean[5:].strip()[:200],
                "source": "sqlmap",
                "severity": "high",
            }
        elif current and clean.startswith("Title:"):
            current["title"] = clean[6:].strip()[:500]
        elif current and clean.startswith("Payload:"):
            current["payload"] = clean[8:].strip()[:1500]
        elif "back-end DBMS:" in clean:
            dbms = clean.split("back-end DBMS:", 1)[1].strip()[:200]
    if current and current.get("title"):
        findings.append(current)
    for finding in findings:
        finding["dbms"] = dbms
    return findings[:100]


def parse_report(engine, text, status, detail="", counters=None):
    counters = counters or {}
    findings = sqlmap_findings(text) if engine == "sqlmap" else []
    urls, tests, blocked, technologies = [], [], [], []
    input_count = None
    csv_rows, csv_columns = [], []
    for line in text.splitlines():
        if "[INFO] testing '" in line and len(tests) < 60:
            tests.append(line.split("[INFO] testing ", 1)[1].strip().strip("'"))
        if "[INFO] testing URL '" in line:
            match = re.search(r"testing URL '([^']+)'", line)
            if match:
                urls.append(match.group(1))
        if "skipping URL '" in line or "skipping to the next target" in line:
            match = re.search(r"(?:skipping URL|URL) '([^']+)'", line)
            if match:
                blocked.append(match.group(1))
        try:
            row = json.loads(line)
            if not isinstance(row, dict):
                continue
            if row.get("engine") == engine and isinstance(row.get("requests"), int):
                counters = {**counters, **{k: row[k] for k in ("requests", "proxy_errors") if k in row}}
            if "input_url_count" in row:
                input_count = row["input_url_count"]
            if row.get("redline_artifact") == "sqlmap-csv-columns":
                csv_columns = row.get("columns", [])[:20]
            if row.get("redline_artifact") == "sqlmap-csv" and isinstance(row.get("row"), dict):
                csv_rows.append(row["row"])
            if row.get("redline_artifact") == "url":
                urls.append(row.get("url", ""))
            if row.get("redline_artifact") == "sqlmap-finding":
                data = row.get("finding", {})
                if isinstance(data, dict) and data.get("title"):
                    findings.append(data)
            if engine == "nuclei" and row.get("template-id") and row.get("info"):
                info = row["info"]
                if not isinstance(info, dict):
                    continue
                findings.append(
                    {
                        "title": str(info.get("name", row["template-id"]))[:500],
                        "severity": str(info.get("severity", "unknown"))[:30],
                        "template": str(row["template-id"])[:200],
                        "url": str(row.get("matched-at", row.get("host", "")))[:1024],
                        "evidence": str(row.get("extracted-results", ""))[:2000],
                        "source": "nuclei",
                    }
                )
            if engine == "httpx" and row.get("url") and "status_code" in row:
                urls.append(row["url"])
                technologies.extend(row.get("tech", []))
        except (ValueError, TypeError):
            continue
    unique = {}
    for finding in findings:
        if not finding.get("url") and any(
            all(old.get(k) == finding.get(k) for k in ("title", "parameter", "place"))
            for old in unique.values()
        ):
            continue
        identity = tuple(str(finding.get(k, "")) for k in ("title", "parameter", "url", "template"))
        unique[identity] = finding
    findings = list(unique.values())[:100]
    lower = text.lower()
    auth_blocked = engine == "sqlmap" and ("not authorized" in lower or "403 (forbidden)" in lower)
    no_inputs = engine == "sqlmap" and any(
        s in lower
        for s in ("no parameter(s) found", "no usable links", "no forms found", "no testable parameters")
    )
    no_inputs = no_inputs and not tests and not findings
    if status in ("Running", "Queued"):
        verdict, title = "running", "Перевірка триває"
    elif findings:
        verdict, title = "findings", "Інструмент повідомив про проблему"
    elif auth_blocked:
        verdict, title = "needs_login", "Потрібно увійти на сайт"
    elif status == "Cancelled":
        verdict, title = "cancelled", "Перевірку зупинено"
    elif status in ("Partial", "TimedOut") or "PARTIAL:" in text:
        verdict, title = "partial", "Перевірка не завершена"
    elif status == "Failed":
        verdict, title = "error", "Інструмент не завершив перевірку"
    elif no_inputs:
        verdict, title = "no_inputs", "Не знайдено параметрів для перевірки"
    elif engine in ("httpx", "katana"):
        verdict, title = "discovered", "Дані про сайт зібрано"
    else:
        verdict, title = "no_findings", "Проблем не підтверджено"
    return {
        "engine": engine,
        "status": status,
        "verdict": verdict,
        "title": title,
        "detail": detail,
        "requests": counters.get("requests"),
        "proxy_errors": counters.get("proxy_errors"),
        "input_url_count": input_count,
        "findings": findings,
        "finding_count": len(findings),
        "urls": list(dict.fromkeys(urls))[:200],
        "blocked_urls": list(dict.fromkeys(blocked))[:100],
        "tests": list(dict.fromkeys(tests))[:60],
        "technologies": list(dict.fromkeys(technologies))[:40],
        "csv_rows": csv_rows[:200],
        "csv_columns": csv_columns,
        "coverage_complete": status == "Succeeded" and not auth_blocked and not no_inputs,
    }
