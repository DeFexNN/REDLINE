from center.fingerprinting import http_identity


def test_distinct_server_runtime_and_application_versions_have_evidence():
    value = http_identity(
        b"HTTP/1.0 200 OK\r\nServer: WSGIServer/0.2 CPython/3.12.10\r\nX-Powered-By: PHP/8.3.2",
        b'<title>Notes &amp; Files</title><meta content="WordPress 6.7.1" name="generator">',
    )
    assert value["product"] == "WSGIServer" and value["version"] == "0.2"
    assert {t["product"]: t["version"] for t in value["technologies"]} == {
        "WSGIServer": "0.2",
        "CPython": "3.12.10",
        "PHP": "8.3.2",
        "WordPress": "6.7.1",
    }
    assert value["title"] == "Notes & Files"
    assert all(t["source"] and t["evidence"] for t in value["technologies"])


def test_custom_demo_version_is_reported_without_inventing_an_app_version():
    value = http_identity(b"HTTP/1.0 200 OK\r\nServer: ADLab/1.0", b"<title>Team 1 / notes</title>")
    assert value["version"] == "1.0" and len(value["technologies"]) == 1
    value = http_identity(b"HTTP/1.0 200 OK\r\nServer: nginx", b"<title>notes</title>")
    assert value["product"] == "nginx" and value["version"] == ""
