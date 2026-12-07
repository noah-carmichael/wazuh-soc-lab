import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from wazuh_report import narrate

FACTS = {"finding": "Pillow accounts for 53 of 3,312 findings (2%).", "findings": 53, "share_percent": 2}


def test_guard_accepts_text_that_uses_only_given_numbers():
    ok = "Pillow has 53 findings, about 2% of the 3,312 total."
    assert narrate.check_text(ok, FACTS) == []


def test_guard_rejects_invented_numbers_and_cves():
    assert any("numbers" in p for p in narrate.check_text("There are 90 findings.", FACTS))
    assert any("CVE" in p for p in narrate.check_text("It includes CVE-2024-12345 with 53 findings.", FACTS))
    assert narrate.check_text("", FACTS)
    assert narrate.check_text("x" * 800, FACTS)


class _Handler(BaseHTTPRequestHandler):
    reply = "ok"

    def do_POST(self):
        self.rfile.read(int(self.headers["Content-Length"]))
        body = json.dumps({"response": type(self).reply}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


@pytest.fixture
def server():
    httpd = HTTPServer(("127.0.0.1", 0), _Handler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{httpd.server_address[1]}"
    httpd.shutdown()


def test_ollama_narrator_accepts_clean_text(server):
    _Handler.reply = "Pillow has 53 findings, about 2% of the total."
    text, note = narrate.OllamaNarrator(server, "m").narrate(FACTS, "improvement")
    assert text.startswith("Pillow") and note is None


def test_ollama_narrator_falls_back_when_text_is_rejected(server):
    _Handler.reply = "Pillow has 99 findings."
    text, note = narrate.OllamaNarrator(server, "m").narrate(FACTS, "improvement")
    assert text is None and "rejected" in note


def test_ollama_narrator_falls_back_when_server_is_down():
    text, note = narrate.OllamaNarrator("http://127.0.0.1:9", "m", timeout=2).narrate(FACTS, "improvement")
    assert text is None and "unavailable" in note


def test_attach_uses_template_when_model_text_rejected(server, tmp_path):
    from wazuh_report import analyze, db, sample
    conn = db.connect(str(tmp_path / "t.db"))
    r1, r2 = sample.sample_snapshots()
    db.save_snapshot(conn, r1)
    db.save_snapshot(conn, r2)
    a = analyze.analyze(conn)
    _Handler.reply = "Everything is fine with 12345 findings."
    narrate.attach(a, narrate.OllamaNarrator(server, "m"))
    assert a["summary_text"] is None and "rejected" in a["summary_note"]
    assert all(i["narrative"] is None for i in a["improvements"])
