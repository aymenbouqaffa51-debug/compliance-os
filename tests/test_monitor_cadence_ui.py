from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_monitor_ui_discloses_the_real_background_schedule_and_its_limitations():
    page = (ROOT / "frontend/app/monitors/page.tsx").read_text(encoding="utf-8")
    messages = (ROOT / "frontend/lib/messages/dashboard.ts").read_text(encoding="utf-8")
    worker = (ROOT / "backend/app/worker.py").read_text(encoding="utf-8")
    compose = (ROOT / "docker-compose.prod.yml").read_text(encoding="utf-8")
    assert 't("mon.cadence.title")' in page
    assert 't("mon.cadence.collectors")' in page
    assert 't("mon.cadence.review")' in page
    assert 't("mon.cadence.note")' in page
    assert 'crontab(minute=0, hour="*/6")' in worker
    assert 'crontab(minute="*/15", hour="*")' in worker
    assert 'worker:' in compose and 'beat:' in compose
    assert 'their live health is not currently exposed on this page' in messages
    assert 'cette étape ne collecte pas de nouvelles données' in messages
