"""Interface locale : fonctionnement et protections."""

import http.client
import json
import threading

import pytest

from cbomscan.server import HOST, Server


@pytest.fixture
def web(tmp_path):
    root = tmp_path / "autorise"
    (root / "projet").mkdir(parents=True)
    (root / "projet" / "app.py").write_text("import hashlib\nhashlib.md5(b'x')\n")
    (tmp_path / "secret").mkdir()
    (tmp_path / "secret" / "s.py").write_text("import hashlib\nhashlib.sha1(b'x')\n")
    (root / "evasion").symlink_to(tmp_path / "secret", target_is_directory=True)
    server = Server(root, 0)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield server
    server.shutdown()
    server.server_close()


def request(server, method="GET", url="/", body=None, headers=None, token=True):
    connection = http.client.HTTPConnection(HOST, server.server_port, timeout=10)
    sent = {"X-CBOM-Token": server.token} if token else {}
    if body is not None:
        sent["Content-Type"] = "application/json"
        body = json.dumps(body) if not isinstance(body, str) else body
    sent.update(headers or {})
    connection.request(method, url, body=body, headers=sent)
    response = connection.getresponse()
    content = response.read().decode()
    connection.close()
    return response, content


def scan_request(server, path, **options):
    response, content = request(server, "POST", "/api/scan", {"path": path}, **options)
    return response.status, json.loads(content)


def test_listens_on_loopback_only(web):
    assert web.server_address[0] == "127.0.0.1"


def test_page_and_security_headers(web):
    response, page = request(web, token=False)
    assert response.status == 200 and web.token in page
    assert "connect-src 'self'" in response.headers["Content-Security-Policy"]
    assert response.headers["X-Frame-Options"] == "DENY"
    assert "Access-Control-Allow-Origin" not in response.headers
    assert str(web.root) not in page  # le chemin absolu n'est pas dans la page


def test_browse_hides_symlinks(web):
    response, content = request(web, url="/api/folders?path=")
    assert response.status == 200 and json.loads(content)["folders"] == ["projet"]


def test_scan(web):
    status, data = scan_request(web, "projet")
    assert status == 200
    assert data["report"]["gate"]["passed"] is False
    assert [f["rule"] for f in data["report"]["findings"]] == ["CR001"]
    assert json.loads(data["cbom"])["specVersion"] == "1.6"
    assert json.loads(data["sarif"])["version"] == "2.1.0"


def test_scan_writes_nothing(web):
    before = sorted(p for p in web.root.rglob("*"))
    scan_request(web, "projet")
    assert sorted(p for p in web.root.rglob("*")) == before


@pytest.mark.parametrize("path", ["..", "../secret", "projet/../../secret", "/etc", "evasion", "evasion/s.py"])
def test_cannot_leave_the_allowed_folder(web, path):
    status, data = scan_request(web, path)
    assert status == 403, data
    response, _ = request(web, url=f"/api/folders?path={path}")
    assert response.status == 403


def test_root_scan_does_not_follow_symlinks(web):
    _, data = scan_request(web, "")
    assert {f["rule"] for f in data["report"]["findings"]} == {"CR001"}


@pytest.mark.parametrize("options", [
    {"token": False},
    {"headers": {"X-CBOM-Token": "faux"}, "token": False},
    {"headers": {"Origin": "https://attaquant.example"}},
    {"headers": {"Origin": "null"}},
    {"headers": {"Host": "attaquant.example:8765"}},
])
def test_hostile_requests_are_refused(web, options):
    assert scan_request(web, "projet", **options)[0] == 403


def test_dns_rebinding_cannot_read_the_token(web):
    response, content = request(web, headers={"Host": "attaquant.example"}, token=False)
    assert response.status == 403 and web.token not in content


@pytest.mark.parametrize("body, expected", [
    ("pas du json", 400), ("[]", 400), ("{}", 400), ('{"path": 3}', 400),
    ('{"path": "projet", "strict_pqc": "oui"}', 400), ('{"path": "' + "a" * 20000 + '"}', 400),
    ('{"path": "absent"}', 404),
])
def test_invalid_requests(web, body, expected):
    response, _ = request(web, "POST", "/api/scan", body)
    assert response.status == expected


def test_form_content_type_is_refused(web):
    response, _ = request(web, "POST", "/api/scan", '{"path": "projet"}',
                          headers={"Content-Type": "text/plain"})
    assert response.status == 415


def test_serve_requires_a_folder():
    from typer.testing import CliRunner

    from cbomscan.cli import app

    assert CliRunner().invoke(app, ["--serve"]).exit_code == 2


# Cas limites
def test_unknown_pages_and_methods(web):
    assert request(web, url="/inconnue", token=False)[0].status == 404
    assert request(web, url="/api/inconnu")[0].status == 404
    assert request(web, "POST", "/autre", {"path": ""})[0].status == 404
    assert request(web, "PUT", "/", token=False)[0].status in {404, 501}


def test_internal_errors_never_leak_a_traceback(web, monkeypatch):
    from cbomscan import server

    def boom(*args, **kwargs):
        raise RuntimeError("secret interne /Users/moi")

    monkeypatch.setattr(server, "run_scan", boom)
    response, content = request(web, "POST", "/api/scan", {"path": "projet"})
    assert response.status == 500 and "secret" not in content and "/Users" not in content
    assert json.loads(content) == {"error": "erreur interne : RuntimeError"}


def test_listing_a_file_is_rejected_and_listing_is_capped(web, monkeypatch):
    from cbomscan import server

    assert request(web, url="/api/folders?path=projet/app.py")[0].status == 400
    for index in range(5):
        (web.root / f"d{index}").mkdir()
    monkeypatch.setattr(server, "MAX_ENTRIES", 3)
    data = json.loads(request(web, url="/api/folders?path=")[1])
    assert len(data["folders"]) == 3 and data["truncated"] is True


def test_too_many_files_asks_for_a_subfolder(web, monkeypatch):
    from cbomscan import server

    for index in range(4):
        (web.root / "projet" / f"f{index}.py").write_text("x = 1\n")
    monkeypatch.setattr(server, "MAX_FILES", 3)
    status, data = scan_request(web, "projet")
    assert status == 413 and "sous-dossier" in data["error"]


def test_config_of_the_scanned_folder_is_used_and_validated(web):
    (web.root / "projet" / ".cbomscan.yml").write_text("disabled_rules: [CR001]\n")
    assert scan_request(web, "projet")[1]["report"]["gate"]["passed"] is True
    (web.root / "projet" / ".cbomscan.yml").write_text("oups: 1\n")
    status, data = scan_request(web, "projet")
    assert status == 422 and "clés inconnues" in data["error"]


def test_strict_mode_is_honoured(web):
    (web.root / "projet" / "q.py").write_text(
        "from cryptography.hazmat.primitives.asymmetric import x25519\nx25519.X25519PrivateKey.generate()\n")
    (web.root / "projet" / "app.py").write_text("x = 1\n")
    assert scan_request(web, "projet")[1]["report"]["gate"]["passed"] is True
    body = {"path": "projet", "strict_pqc": True}
    _, content = request(web, "POST", "/api/scan", body)
    assert json.loads(content)["report"]["gate"]["passed"] is False


def test_page_for_an_analysed_hostile_name_stays_inert(web):
    (web.root / "projet" / "<img src=x onerror=alert(1)>.py").write_text("import hashlib\nhashlib.md5(b'')\n")
    _, data = scan_request(web, "projet")
    assert any("<img" in f["path"] for f in data["report"]["findings"])  # donnée brute : rendue par textContent
    _, page = request(web, token=False)
    assert "<img" not in page


def test_serve_function_starts_and_stops(tmp_path, monkeypatch, capsys):
    from cbomscan import server

    def interrupted(self):
        raise KeyboardInterrupt

    monkeypatch.setattr(server.Server, "serve_forever", interrupted)
    server.serve(tmp_path, 0)
    output = capsys.readouterr().out
    assert "http://127.0.0.1:" in output and "Arrêt" in output


def test_the_page_never_reveals_where_the_folder_is_on_the_machine(tmp_path):
    from cbomscan.server import run_scan

    (tmp_path / "projet").mkdir()
    (tmp_path / "projet" / "a.py").write_text("import hashlib\nhashlib.md5(b'')\n")
    payload = run_scan(tmp_path.resolve(), "projet", False)
    assert str(tmp_path.resolve()) not in json.dumps(payload)

