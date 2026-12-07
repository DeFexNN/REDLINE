import json

from center.db import DB, Document, Run
from center.scanner_worker.report_parser import parse_report
from center.security import encrypt


def test_sqlmap_native_confirmation_becomes_readable_finding():
    output = """[INFO] testing URL 'http://127.0.0.2:8080/search?q=book'
Parameter: q (GET)
    Type: boolean-based blind
    Title: AND boolean-based blind - WHERE or HAVING clause
    Payload: q=book' AND 12=12--
back-end DBMS: SQLite
"""
    report = parse_report("sqlmap", output, "Succeeded", counters={"requests": 42})
    assert report["verdict"] == "findings" and report["finding_count"] == 1
    assert report["findings"][0]["parameter"] == "q"
    assert report["findings"][0]["dbms"] == "SQLite"
    assert "AND 12=12" in report["findings"][0]["payload"]
    assert report["requests"] == 42


def test_sqlmap_heuristic_alone_is_not_a_finding():
    output = "[WARNING] heuristic (basic) test shows that GET parameter 'q' might be injectable\n[WARNING] GET parameter 'q' does not seem to be injectable"
    report = parse_report("sqlmap", output, "Succeeded")
    assert report["finding_count"] == 0


def test_auth_denial_is_not_a_clean_scan():
    output = "[ERROR] not authorized, skipping URL 'http://127.0.0.2:8080/private?id=1'"
    report = parse_report("sqlmap", output, "Succeeded")
    assert report["verdict"] == "needs_login" and not report["coverage_complete"]
    assert report["blocked_urls"] == ["http://127.0.0.2:8080/private?id=1"]


def test_nuclei_timeout_and_native_finding_can_coexist():
    output = (
        json.dumps(
            {
                "template-id": "sample-exposure",
                "info": {"name": "Exposed sample", "severity": "medium"},
                "matched-at": "http://127.0.0.2:8080/.env",
            }
        )
        + "\nPARTIAL: time ended"
    )
    report = parse_report("nuclei", output, "Partial")
    assert report["finding_count"] == 1 and not report["coverage_complete"]
    assert report["findings"][0]["template"] == "sample-exposure"


def test_saved_worker_log_and_csv_are_preserved_as_evidence():
    finding = {
        "title": "Error based",
        "parameter": "q",
        "place": "GET",
        "type": "error-based",
        "payload": "q=sample",
        "dbms": "SQLite",
    }
    output = "\n".join(
        json.dumps(row)
        for row in [
            {"redline_artifact": "sqlmap-finding", "finding": finding},
            {"redline_artifact": "sqlmap-csv-columns", "columns": ["Target URL", "Parameter"]},
            {
                "redline_artifact": "sqlmap-csv",
                "row": {"Target URL": "http://127.0.0.2:8080/search?q=book", "Parameter": "q"},
            },
        ]
    )
    report = parse_report("sqlmap", output, "Succeeded")
    assert report["finding_count"] == 1 and report["csv_columns"] == ["Target URL", "Parameter"]
    assert report["csv_rows"][0]["Parameter"] == "q"


def test_report_endpoint_reads_historical_output_without_network(captain):
    with DB.begin() as db:
        doc = Document(
            kind="scanner-jobs",
            name="Historical sqlmap",
            body={
                "engine": "sqlmap",
                "host": "127.0.0.2",
                "port": 8080,
                "summary": {"requests": 30, "detail": "Потрібен вхід"},
            },
        )
        db.add(doc)
        db.flush()
        run = Run(document_id=doc.id, status="Partial", exit_code=0, error="")
        db.add(run)
        db.flush()
        rid = run.id
        db.add(
            Document(
                kind="run-stdout",
                name=str(rid),
                body={
                    "ciphertext": encrypt(
                        "[ERROR] not authorized, skipping URL 'http://127.0.0.2:8080/download?name=sample'"
                    )
                },
            )
        )
    response = captain.get(f"/api/scanners/jobs/{rid}/report")
    assert response.status_code == 200, response.text
    data = response.json()
    assert data["title"] == "Потрібно увійти на сайт" and data["requests"] == 30
    assert data["run_id"] == rid and data["host"] == "127.0.0.2"
    assert captain.get("/api/scanners/jobs/999999/report").status_code == 404
