"""Тесты: состояние мониторинга, хранилище, окно уведомлений, сканирование."""

from __future__ import annotations

import os
import shutil
import ssl
import tempfile
import time
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest import mock

from netmon.checks import CheckResult
from netmon.config import Config, MonitorConfig, NetworkConfig
from netmon.models import Host
from netmon.monitor import Event, Monitor
from netmon.names import parse_nbtstat, resolve, short_name
from netmon.schedule import Clock, parse_window
from netmon.scan import live_hosts, pick_name, resolve_targets
from netmon.storage import Storage

FAIL = CheckResult(False, None, "нет ответа")
OK = CheckResult(True, 1.5, "ответ получен")


def at(hours: int, minutes: int = 0) -> float:
    """Локальная метка времени на конкретный час — для детерминированных тестов."""
    return datetime(2026, 1, 15, hours, minutes).timestamp()


def make_storage(test: unittest.TestCase) -> Storage:
    test.tmp = tempfile.TemporaryDirectory()
    test.addCleanup(test.tmp.cleanup)
    storage = Storage(os.path.join(test.tmp.name, "test.sqlite3"))
    test.addCleanup(storage.close)
    return storage


# ----------------------------------------------------------------- расписание


class ClockTest(unittest.TestCase):
    def test_parse_window(self) -> None:
        self.assertEqual(parse_window("07:00-22:30"), (420, 1350))
        self.assertEqual(parse_window("7-22"), (420, 1320))
        self.assertIsNone(parse_window(""))
        self.assertIsNone(parse_window("always"))
        with self.assertRaises(ValueError):
            parse_window("22:30")
        with self.assertRaises(ValueError):
            parse_window("25:00-26:00")

    def test_window_07_00_22_30(self) -> None:
        clock = Clock("07:00-22:30")
        self.assertTrue(clock.is_open(at(7, 0)))
        self.assertTrue(clock.is_open(at(12, 0)))
        self.assertTrue(clock.is_open(at(22, 29)))
        self.assertFalse(clock.is_open(at(22, 30)))
        self.assertFalse(clock.is_open(at(23, 0)))
        self.assertFalse(clock.is_open(at(6, 59)))
        self.assertEqual(clock.describe(), "07:00–22:30")

    def test_window_across_midnight(self) -> None:
        clock = Clock("22:30-07:00")
        self.assertTrue(clock.is_open(at(23, 0)))
        self.assertTrue(clock.is_open(at(3, 0)))
        self.assertFalse(clock.is_open(at(12, 0)))

    def test_window_always(self) -> None:
        clock = Clock("")
        self.assertTrue(clock.is_open(at(3, 0)))
        self.assertEqual(clock.describe(), "круглосуточно")

    def test_timezone(self) -> None:
        try:
            clock = Clock("07:00-22:30", "Europe/Moscow")
        except ValueError:
            self.skipTest("нет базы часовых поясов (tzdata)")
        # 04:00 UTC = 07:00 MSK — окно открыто; 03:00 UTC = 06:00 MSK — закрыто.
        self.assertTrue(clock.is_open(datetime(2026, 1, 15, 4, 0, tzinfo=timezone.utc).timestamp()))
        self.assertFalse(clock.is_open(datetime(2026, 1, 15, 3, 0, tzinfo=timezone.utc).timestamp()))


# ------------------------------------------------------------------ мониторинг


class MonitorTest(unittest.IsolatedAsyncioTestCase):
    def setUp(self) -> None:
        self.storage = make_storage(self)
        self.config = Config(
            monitor=MonitorConfig(
                default_interval=1,
                timeout=1,
                workers=4,
                flap_threshold=2,
                down_repeat_minutes=0,
            )
        )
        self.events: list[tuple[str, str]] = []

        async def on_event(event):
            self.events.append((event.kind, event.host.name))

        self.monitor = Monitor(self.storage, self.config, on_event=on_event)

    def _add(self, name: str = "node", address: str = "10.0.0.1") -> None:
        self.storage.add_host(Host(name=name, address=address))

    async def _apply(self, *results: CheckResult) -> None:
        async def fake_check(host, timeout):
            return results[self._step]

        for step, result in enumerate(results):
            self._step = step
            host = self.storage.get_host("node")
            with mock.patch("netmon.monitor.check", new=fake_check):
                pair = await self.monitor._probe(host)
            await self.monitor._apply([pair])

    async def test_down_only_after_threshold(self) -> None:
        self._add()
        await self._apply(FAIL)
        self.assertEqual(self.events, [], "одной неудачи мало для оповещения")
        self.assertIsNone(self.storage.get_host("node").ok)

        await self._apply(FAIL)
        self.assertEqual(self.events, [("down", "node")])
        self.assertFalse(self.storage.get_host("node").ok)

    async def test_no_duplicate_down_events(self) -> None:
        self._add()
        await self._apply(FAIL, FAIL, FAIL, FAIL)
        self.assertEqual(self.events, [("down", "node")])

    async def test_recovery_emits_up(self) -> None:
        self._add()
        await self._apply(FAIL, FAIL)
        await self._apply(OK)
        self.assertEqual([kind for kind, _ in self.events], ["down", "up"])
        host = self.storage.get_host("node")
        self.assertTrue(host.ok)
        self.assertEqual(host.consecutive_failures, 0)
        self.assertEqual(host.latency, 1.5)

    async def test_reminder_for_still_down(self) -> None:
        self.config.monitor.down_repeat_minutes = 1
        self._add()
        await self._apply(FAIL, FAIL)
        self.assertEqual([kind for kind, _ in self.events], ["down"])

        host = self.storage.get_host("node")
        self.storage.update_state(
            "node",
            ok=False,
            consecutive_failures=host.consecutive_failures,
            latency=None,
            detail=host.detail,
            changed_at=host.changed_at,
            last_notified=time.time() - 120,
        )
        await self._apply(FAIL)
        self.assertEqual([kind for kind, _ in self.events], ["down", "still_down"])

    async def test_checked_at_is_saved(self) -> None:
        self._add()
        await self._apply(OK)
        self.assertIsNotNone(self.storage.get_host("node").checked_at)

    async def test_transitions_are_saved_to_history(self) -> None:
        self._add()
        await self._apply(FAIL, FAIL)
        await self._apply(OK)
        kinds = [kind for _at, _name, kind in self.storage.list_events(0.0)]
        self.assertEqual(kinds, ["down", "up"])

    async def test_pending_failure_survives_and_counts(self) -> None:
        self._add()
        await self._apply(FAIL)
        host = self.storage.get_host("node")
        self.assertEqual(host.consecutive_failures, 1)
        self.assertIsNone(host.ok, "пока порог не достигнут, состояние не меняется")
        self.assertEqual(host.detail, "нет ответа")

    async def test_broken_check_does_not_stop_the_tick(self) -> None:
        self.storage.add_host(Host(name="node", address="10.0.0.1"))
        self.storage.add_host(Host(name="other", address="10.0.0.2"))

        async def fake_check(host, timeout):
            if host.name == "node":
                raise RuntimeError("сломалось")
            return OK

        with mock.patch("netmon.monitor.check", new=fake_check):
            await self.monitor._tick()

        broken = self.storage.get_host("node")
        self.assertEqual(broken.consecutive_failures, 1)
        self.assertIn("ошибка проверки", broken.detail)
        self.assertIsNotNone(broken.checked_at)
        # Соседний узел всё равно проверен.
        self.assertTrue(self.storage.get_host("other").ok)


# ------------------------------------------------------------ окно и сводка


class _FakeBot:
    def __init__(self) -> None:
        self.sent: list[tuple[int, str]] = []

    async def send_message(self, chat_id, text, **_kwargs):
        self.sent.append((chat_id, text))


class _FakeApp:
    def __init__(self) -> None:
        self.bot = _FakeBot()


class NotifierTest(unittest.IsolatedAsyncioTestCase):
    def setUp(self) -> None:
        from netmon.notify import Notifier

        self.storage = make_storage(self)
        self.storage.add_subscriber(1, "chat")
        self.app = _FakeApp()
        self.clock = Clock("07:00-22:30")
        self.notifier = Notifier(self.app, self.storage, self.clock)

    @staticmethod
    def _event(kind: str, moment: float) -> Event:
        host = Host(name="router", address="192.168.124.1", ok=kind != "up", changed_at=moment)
        return Event(host=host, kind=kind, result=FAIL, at=moment)

    async def test_event_outside_window_is_deferred(self) -> None:
        await self.notifier(self._event("down", at(23, 0)))
        self.assertEqual(self.app.bot.sent, [], "ночью оповещения не отправляются")
        self.assertEqual(len(self.storage.list_outbox()), 1)

    async def test_digest_sent_when_window_opens(self) -> None:
        await self.notifier(self._event("down", at(23, 0)))
        await self.notifier(self._event("up", at(23, 30)))
        self.assertEqual(len(self.storage.list_outbox()), 2)

        await self.notifier.tick(at(8, 0))
        self.assertEqual(len(self.app.bot.sent), 1)
        _chat_id, text = self.app.bot.sent[0]
        self.assertIn("Сводка", text)
        self.assertIn("router", text)
        self.assertEqual(self.storage.list_outbox(), [], "сводка очищает очередь")

    async def test_reminders_not_queued(self) -> None:
        await self.notifier(self._event("still_down", at(23, 0)))
        self.assertEqual(self.storage.list_outbox(), [])

    async def test_event_inside_window_sent_immediately(self) -> None:
        await self.notifier(self._event("down", at(12, 0)))
        self.assertEqual(len(self.app.bot.sent), 1)
        self.assertIn("недоступен", self.app.bot.sent[0][1])
        self.assertEqual(self.storage.list_outbox(), [])


# ---------------------------------------------------------------- хранилище


class StorageTest(unittest.TestCase):
    def setUp(self) -> None:
        self.storage = make_storage(self)

    def test_seed_is_idempotent(self) -> None:
        hosts = [{"name": "router", "address": "192.168.124.1", "network": "Сеть 124"}]
        self.assertEqual(self.storage.seed(hosts), 1)
        self.assertEqual(self.storage.seed(hosts), 0)
        self.assertEqual(self.storage.get_host("router").network, "Сеть 124")

    def test_add_find_remove(self) -> None:
        self.storage.add_host(
            Host(name="nas", address="192.168.147.10", kind="tcp", port=445, network="Сеть 147")
        )
        self.assertIsNotNone(self.storage.find_host("nas"))
        self.assertIsNotNone(self.storage.find_host("192.168.147.10"))
        host = self.storage.get_host("nas")
        self.assertEqual(host.target, "192.168.147.10:445")
        self.assertEqual(host.network, "Сеть 147")
        self.assertTrue(self.storage.set_enabled("nas", False))
        self.assertEqual(self.storage.list_hosts(enabled_only=True), [])
        self.assertTrue(self.storage.remove_host("nas"))
        self.assertFalse(self.storage.remove_host("nas"))

    def test_subscribers(self) -> None:
        self.assertTrue(self.storage.add_subscriber(1, "chat"))
        self.assertFalse(self.storage.add_subscriber(1, "chat"))
        self.storage.set_notify(1, False)
        self.assertEqual(self.storage.list_subscribers(notify_only=True), [])
        self.storage.set_notify(1, True)
        self.assertEqual(self.storage.list_subscribers(notify_only=True), [(1, True)])

    def test_rename_host_keeps_state(self) -> None:
        self.storage.add_host(Host(name="192.168.124.1", address="192.168.124.1"))
        self.storage.add_host(Host(name="nas", address="192.168.147.10"))
        self.storage.update_state(
            "192.168.124.1",
            ok=False,
            consecutive_failures=2,
            latency=None,
            detail="нет ответа",
            changed_at=10.0,
            last_notified=None,
        )
        self.assertTrue(self.storage.rename_host("192.168.124.1", "gw-124"))
        renamed = self.storage.get_host("gw-124")
        self.assertEqual(renamed.address, "192.168.124.1")
        self.assertFalse(renamed.ok)
        self.assertEqual(renamed.consecutive_failures, 2)
        self.assertIsNone(self.storage.get_host("192.168.124.1"))
        self.assertFalse(self.storage.rename_host("gw-124", "nas"), "имя занято")
        self.assertFalse(self.storage.rename_host("нет-такого", "другое"))

    def test_outbox(self) -> None:
        self.storage.add_outbox(1.0, "a", "down", "таймаут")
        self.storage.add_outbox(2.0, "a", "up", "")
        items = self.storage.list_outbox()
        self.assertEqual([item[3] for item in items], ["down", "up"])
        self.storage.remove_outbox([items[0][0]])
        self.assertEqual([item[3] for item in self.storage.list_outbox()], ["up"])

    def test_group_defaults_to_pc_and_can_change(self) -> None:
        self.storage.add_host(Host(name="pc1", address="10.0.0.1"))
        self.assertEqual(self.storage.get_host("pc1").group, "pc")

        self.storage.add_host(Host(name="site1", address="example.com", group="site"))
        self.assertEqual(self.storage.get_host("site1").group, "site")

        self.assertTrue(self.storage.set_group("site1", "pc"))
        self.assertEqual(self.storage.get_host("site1").group, "pc")
        self.assertFalse(self.storage.set_group("нет-такого", "site"))

    def test_migration_marks_old_hosts_as_pc(self) -> None:
        import sqlite3

        path = Path(self.tmp.name) / "old.sqlite3"
        conn = sqlite3.connect(path)
        conn.execute(
            "CREATE TABLE hosts ("
            " name TEXT PRIMARY KEY, address TEXT NOT NULL,"
            " kind TEXT NOT NULL DEFAULT 'icmp', port INTEGER, interval INTEGER,"
            " timeout REAL, enabled INTEGER NOT NULL DEFAULT 1,"
            " ok INTEGER, consecutive_failures INTEGER NOT NULL DEFAULT 0,"
            " changed_at REAL, last_notified REAL, latency REAL,"
            " detail TEXT NOT NULL DEFAULT '')"
        )
        conn.execute("INSERT INTO hosts (name, address) VALUES ('old', '10.0.0.1')")
        conn.commit()
        conn.close()

        storage = Storage(path)
        self.addCleanup(storage.close)
        self.assertEqual(storage.get_host("old").group, "pc")


class GroupsTest(unittest.TestCase):
    def test_parse_group(self) -> None:
        from netmon.models import parse_group

        self.assertEqual(parse_group("ПК"), "pc")
        self.assertEqual(parse_group(" pc "), "pc")
        self.assertEqual(parse_group("сайты"), "site")
        self.assertEqual(parse_group("Site"), "site")
        self.assertIsNone(parse_group("роутер"))

    def test_group_titles(self) -> None:
        from netmon.models import group_title

        self.assertEqual(group_title("pc"), "ПК")
        self.assertEqual(group_title("site"), "Сайты")
        self.assertEqual(group_title("site", plural=False), "Сайт")

    def test_host_interval_depends_on_group(self) -> None:
        config = Config()
        self.assertEqual(config.host_interval(Host(name="pc", address="10.0.0.1")), 60)
        self.assertEqual(
            config.host_interval(Host(name="s", address="example.com", group="site")), 3600
        )
        # Свой интервал важнее группового.
        self.assertEqual(
            config.host_interval(
                Host(name="s", address="example.com", group="site", interval=120)
            ),
            120,
        )

    def test_site_interval_from_config(self) -> None:
        from netmon.config import load_config

        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "config.yaml"
            path.write_text("monitor:\n  site_interval: 1800\n", encoding="utf-8")
            config = load_config(path)
        self.assertEqual(config.monitor.site_interval, 1800)
        self.assertEqual(
            config.host_interval(Host(name="s", address="example.com", group="site")), 1800
        )


# ---------------------------------------------------------------- сканирование


class ResolveTargetsTest(unittest.TestCase):
    def setUp(self) -> None:
        self.networks = [
            NetworkConfig("Сеть 124", "192.168.124.0/24"),
            NetworkConfig("Сеть 147", "192.168.147.0/24"),
        ]

    def test_all_networks_by_default(self) -> None:
        targets, unknown = resolve_targets(self.networks, [])
        self.assertEqual(unknown, [])
        self.assertEqual([cidr for _t, cidr, _n in targets],
                         ["192.168.124.0/24", "192.168.147.0/24"])

    def test_by_name_and_cidr(self) -> None:
        targets, unknown = resolve_targets(self.networks, ["Сеть 147"])
        self.assertEqual([t[1] for t in targets], ["192.168.147.0/24"])
        self.assertEqual(targets[0][2], "Сеть 147")

        targets, unknown = resolve_targets(self.networks, ["10.0.0.0/24"])
        self.assertEqual(unknown, [])
        self.assertEqual(targets[0], ("10.0.0.0/24", "10.0.0.0/24", ""))

    def test_unknown_argument(self) -> None:
        _targets, unknown = resolve_targets(self.networks, ["нет-такой"])
        self.assertEqual(unknown, ["нет-такой"])


@unittest.skipUnless(shutil.which("ping"), "нет утилиты ping")
class ScanTest(unittest.IsolatedAsyncioTestCase):
    async def test_live_hosts_localhost(self) -> None:
        live, total = await live_hosts("127.0.0.1/32", timeout=2.0, workers=2)
        self.assertEqual(total, 1)
        self.assertEqual([address for address, _latency, _name in live], ["127.0.0.1"])

    async def test_names_can_be_skipped(self) -> None:
        live, _total = await live_hosts("127.0.0.1/32", timeout=2.0, workers=2, names=False)
        self.assertEqual([name for _address, _latency, name in live], [""])


class PickNameTest(unittest.TestCase):
    """Имя узла: найденное, если свободно, иначе адрес."""

    def setUp(self) -> None:
        self.storage = make_storage(self)
        self.storage.add_host(Host(name="nas", address="192.168.147.10"))

    def test_uses_resolved_name(self) -> None:
        self.assertEqual(pick_name(self.storage, "gw-124", "192.168.124.1"), "gw-124")

    def test_falls_back_to_address(self) -> None:
        self.assertEqual(pick_name(self.storage, "", "192.168.124.1"), "192.168.124.1")
        self.assertEqual(pick_name(self.storage, "   ", "192.168.124.1"), "192.168.124.1")

    def test_avoids_collision_with_other_host(self) -> None:
        self.assertEqual(pick_name(self.storage, "nas", "192.168.124.1"), "192.168.124.1")

    def test_same_address_keeps_name(self) -> None:
        self.assertEqual(pick_name(self.storage, "nas", "192.168.147.10"), "nas")


# --------------------------------------------------------------------- имена


class NamesTest(unittest.IsolatedAsyncioTestCase):
    def test_short_name(self) -> None:
        self.assertEqual(short_name("server01.corp.local"), "server01")
        self.assertEqual(short_name("server01."), "server01")
        self.assertEqual(short_name("  NAS  "), "NAS")
        self.assertEqual(short_name(""), "")
        self.assertEqual(short_name("   "), "")

    def test_parse_nbtstat(self) -> None:
        output = (
            "\nИмя узла NetBIOS     Тип        Состояние\n"
            "----------------------------------------------\n"
            "SERVER01             <00>  UNIQUE      Registered\n"
            "SERVER01             <20>  UNIQUE      Registered\n"
            "WORKGROUP            <00>  GROUP       Registered\n"
        )
        self.assertEqual(parse_nbtstat(output), "SERVER01")
        # Служебные имена браузеров пропускаем.
        self.assertEqual(parse_nbtstat("__MSBROWSE__   <00>  UNIQUE  Registered"), "")
        self.assertEqual(parse_nbtstat(""), "")

    async def test_resolve_returns_string(self) -> None:
        name = await resolve("127.0.0.1", timeout=5.0)
        self.assertIsInstance(name, str)

    async def test_resolve_empty_address(self) -> None:
        self.assertEqual(await resolve("", timeout=1.0), "")


# ------------------------------------------------------------- вид в сообщениях


class HostFormatTest(unittest.TestCase):
    def test_ip_as_name_is_not_duplicated(self) -> None:
        from netmon.bot import _fmt_host

        line = _fmt_host(Host(name="192.168.124.1", address="192.168.124.1", ok=False))
        self.assertEqual(line.count("192.168.124.1"), 1)
        self.assertNotIn("<code>", line)

    def test_real_name_shown_with_address(self) -> None:
        from netmon.bot import _fmt_host

        line = _fmt_host(Host(name="gw-124", address="192.168.124.1", ok=True))
        self.assertIn("gw-124", line)
        self.assertIn("192.168.124.1", line)

    def test_port_shown_when_name_is_address(self) -> None:
        from netmon.bot import _fmt_host

        line = _fmt_host(
            Host(name="192.168.147.10", address="192.168.147.10", kind="tcp", port=445, ok=True)
        )
        self.assertIn("192.168.147.10:445", line)

    def test_scan_line_contains_name(self) -> None:
        from netmon.bot import _live_line

        self.assertEqual(_live_line("192.168.124.1", 3.4, "gw-124"), "  <code>192.168.124.1</code> <b>gw-124</b> — 3 мс")
        self.assertEqual(_live_line("192.168.124.1", None, ""), "  <code>192.168.124.1</code>")

    def test_pending_failure_is_yellow(self) -> None:
        from netmon.bot import _fmt_host, _host_emoji

        host = Host(name="nas", address="192.168.147.10", ok=True, consecutive_failures=1)
        self.assertEqual(_host_emoji(host), "🟡")
        self.assertIn("нет ответа 1 из 2", _fmt_host(host))
        self.assertEqual(_host_emoji(Host(name="a", address="1.1.1.1", ok=True)), "🟢")
        self.assertEqual(_host_emoji(Host(name="a", address="1.1.1.1", ok=False)), "🔴")
        self.assertEqual(_host_emoji(Host(name="a", address="1.1.1.1")), "⚪")

    def test_stale_check_is_reported(self) -> None:
        from netmon.bot import _fmt_host, _freshness_line

        old = Host(name="a", address="1.1.1.1", ok=True, checked_at=time.time() - 3600)
        self.assertIn("не выполняются", _freshness_line([old], 60))
        self.assertIn("проверок нет", _fmt_host(old))

        fresh = Host(name="a", address="1.1.1.1", ok=True, checked_at=time.time())
        self.assertIn("Проверки идут", _freshness_line([fresh], 60))
        self.assertNotIn("проверок нет", _fmt_host(fresh))

        self.assertIn("ещё не было", _freshness_line([Host(name="a", address="1.1.1.1")], 60))


# ------------------------------------------------------------------- журнал


class SettingsTest(unittest.TestCase):
    """/settings показывает то, что реально загружено в бота."""

    def _text(self, tune) -> str:
        from netmon.bot import _settings_text

        config = Config(
            monitor=MonitorConfig(down_repeat_minutes=tune),
            networks=[NetworkConfig("Сеть 124", "192.168.124.0/24")],
            source=r"D:\localmonitor\config.yaml",
        )
        return _settings_text(config, Clock("07:00-22:30"), make_storage(self))

    def test_shows_file_and_repeat(self) -> None:
        text = self._text(90)
        self.assertIn("90 мин", text)
        self.assertIn(r"D:\localmonitor\config.yaml", text)
        self.assertIn("после перезапуска", text)
        self.assertIn("07:00–22:30", text)
        self.assertIn("Сеть 124", text)

    def test_shows_group_intervals(self) -> None:
        text = self._text(90)
        self.assertIn("Проверка ПК: каждые 60 с", text)
        self.assertIn("Проверка сайтов: каждые 3600 с", text)

    def test_zero_means_no_reminders(self) -> None:
        self.assertIn("не напоминать", self._text(0))


class EventsTest(unittest.TestCase):
    def test_add_and_list(self) -> None:
        storage = make_storage(self)
        storage.add_event(100.0, "A", "up")
        storage.add_event(200.0, "A", "down", "нет ответа")
        self.assertEqual(storage.count_events(), 2)
        self.assertEqual(storage.list_events(150.0), [(200.0, "A", "down")])
        self.assertEqual(len(storage.list_events(0.0, 150.0)), 1)

    def test_backfill_uses_last_transition_once(self) -> None:
        storage = make_storage(self)
        storage.add_host(Host(name="PC", address="10.0.0.1"))
        storage.update_state(
            "PC",
            ok=True,
            consecutive_failures=0,
            latency=1.0,
            detail="",
            changed_at=400.0,
            last_notified=None,
        )
        self.assertEqual(storage.backfill_events(), 1)
        self.assertEqual(storage.backfill_events(), 0, "повторно история не дублируется")
        self.assertEqual(storage.list_events(0.0), [(400.0, "PC", "up")])


class ReportPeriodTest(unittest.TestCase):
    """Разбор периода отчёта: дни, одна дата, две даты, диапазон."""

    TODAY = datetime(2026, 12, 5).date()

    def test_parse_report_date(self) -> None:
        from netmon.bot import parse_report_date

        self.assertEqual(parse_report_date("05.12.2026"), self.TODAY)
        self.assertEqual(parse_report_date("5.12.26"), self.TODAY)
        self.assertEqual(parse_report_date("2026-12-05"), self.TODAY)
        self.assertIsNone(parse_report_date("32.12.2026"))
        self.assertIsNone(parse_report_date("завтра"))

    def test_defaults_and_days(self) -> None:
        from netmon.bot import parse_period_args

        self.assertEqual(parse_period_args([], self.TODAY), (self.TODAY, self.TODAY))
        self.assertEqual(
            parse_period_args(["7"], self.TODAY),
            (datetime(2026, 11, 29).date(), self.TODAY),
        )
        self.assertEqual(
            parse_period_args(["01.12.2026"], self.TODAY),
            (datetime(2026, 12, 1).date(), datetime(2026, 12, 1).date()),
        )

    def test_two_dates_and_range(self) -> None:
        from netmon.bot import parse_period_args

        expected = (datetime(2026, 12, 1).date(), self.TODAY)
        self.assertEqual(parse_period_args(["01.12.2026", "05.12.2026"], self.TODAY), expected)
        self.assertEqual(parse_period_args(["01.12.2026-05.12.2026"], self.TODAY), expected)
        self.assertEqual(parse_period_args(["01.12.2026..05.12.2026"], self.TODAY), expected)
        self.assertEqual(
            parse_period_args(["с", "01.12.2026", "по", "05.12.2026"], self.TODAY),
            expected,
        )

    def test_invalid_periods(self) -> None:
        from netmon.bot import parse_period_args

        cases = [
            ["05.12.2026", "01.12.2026"],  # конец раньше начала
            ["06.12.2026"],               # будущая дата
            ["01.01.2025", "05.12.2026"], # больше 366 дней
            ["мусор"],
            ["1", "2", "3"],
        ]
        for args in cases:
            with self.subTest(args=args):
                self.assertIsInstance(parse_period_args(args, self.TODAY), str)


class ReportFlowTest(unittest.IsolatedAsyncioTestCase):
    """Диалог формирования отчёта: кнопки и ввод своего периода."""

    def _context(self, storage: Storage):
        from types import SimpleNamespace

        return SimpleNamespace(
            application=SimpleNamespace(
                bot_data={
                    "config": Config(),
                    "storage": storage,
                    "clock": Clock("07:00-22:30"),
                }
            ),
            args=[],
            user_data={},
        )

    async def test_no_args_shows_period_keyboard(self) -> None:
        from types import SimpleNamespace
        from unittest.mock import AsyncMock

        from netmon.bot import cmd_report

        context = self._context(make_storage(self))
        message = SimpleNamespace(reply_text=AsyncMock())
        update = SimpleNamespace(
            message=message, effective_user=SimpleNamespace(id=1)
        )
        await cmd_report(update, context)

        keyboard = message.reply_text.await_args.kwargs["reply_markup"]
        self.assertEqual(
            [button.callback_data for row in keyboard.inline_keyboard for button in row],
            ["report:today", "report:yesterday", "report:7", "report:30", "report:custom"],
        )

    async def test_custom_period_asks_start_then_end(self) -> None:
        from types import SimpleNamespace
        from unittest.mock import AsyncMock

        from netmon.bot import on_report_date, on_report_period

        context = self._context(make_storage(self))
        query = SimpleNamespace(
            data="report:custom",
            answer=AsyncMock(),
            edit_message_text=AsyncMock(),
            message=SimpleNamespace(reply_text=AsyncMock(), reply_document=AsyncMock()),
        )
        await on_report_period(
            SimpleNamespace(
                callback_query=query, effective_user=SimpleNamespace(id=1)
            ),
            context,
        )
        self.assertEqual(context.user_data["report_period"], {"step": "start"})
        self.assertIn("начальную дату", query.edit_message_text.await_args.args[0])

        start_message = SimpleNamespace(text="01.12.2026", reply_text=AsyncMock())
        await on_report_date(SimpleNamespace(message=start_message), context)
        self.assertEqual(context.user_data["report_period"]["step"], "end")
        self.assertIn("конечную дату", start_message.reply_text.await_args.args[0])

        end_message = SimpleNamespace(text="05.12.2026", reply_text=AsyncMock())
        await on_report_date(SimpleNamespace(message=end_message), context)
        self.assertNotIn("report_period", context.user_data)
        self.assertIn("не зафиксировано", end_message.reply_text.await_args.args[0])

    async def test_cancel_stops_dialog(self) -> None:
        from types import SimpleNamespace
        from unittest.mock import AsyncMock

        from netmon.bot import on_report_date

        context = self._context(make_storage(self))
        context.user_data["report_period"] = {"step": "start"}
        message = SimpleNamespace(text="отмена", reply_text=AsyncMock())
        await on_report_date(SimpleNamespace(message=message), context)

        self.assertNotIn("report_period", context.user_data)
        self.assertIn("отменено", message.reply_text.await_args.args[0])


class ReportTest(unittest.TestCase):
    DAY1 = datetime(2026, 3, 10)
    DAY2 = datetime(2026, 3, 11)

    def _fill(self, storage: Storage) -> None:
        for name, address, network, group in (
            ("PC-1", "10.0.0.1", "Сеть 10", "pc"),
            ("NAS", "10.0.0.2", "Сеть 10", "site"),
            ("SRV", "10.0.0.3", "", "pc"),
        ):
            storage.add_host(
                Host(name=name, address=address, network=network, group=group)
            )
        self._state(storage, "PC-1", True)
        self._state(storage, "SRV", False)
        storage.add_event(self.DAY1.replace(hour=8, minute=5).timestamp(), "PC-1", "up")
        storage.add_event(self.DAY1.replace(hour=9, minute=30).timestamp(), "PC-1", "down")
        storage.add_event(self.DAY1.replace(hour=10, minute=0).timestamp(), "PC-1", "up")
        storage.add_event(self.DAY1.replace(hour=18, minute=45).timestamp(), "PC-1", "down")
        storage.add_event(self.DAY1.replace(hour=7, minute=0).timestamp(), "NAS", "up")
        storage.add_event(self.DAY2.replace(hour=1, minute=15).timestamp(), "PC-1", "up")

    @staticmethod
    def _state(storage: Storage, name: str, ok: bool) -> None:
        storage.update_state(
            name,
            ok=ok,
            consecutive_failures=0 if ok else 2,
            latency=1.5 if ok else None,
            detail="" if ok else "нет ответа",
            changed_at=datetime(2026, 3, 10, 7, 0).timestamp(),
            last_notified=None,
        )

    def _networks(self):
        return [NetworkConfig("Сеть 10", "10.0.0.0/24")]

    def test_first_up_and_last_down(self) -> None:
        from netmon.report import report_rows

        storage = make_storage(self)
        self._fill(storage)
        rows = report_rows(storage, self.DAY1.date(), self.DAY2.date(), networks=self._networks())

        # Все узлы на каждый день: 3 узла × 2 дня.
        self.assertEqual([row.number for row in rows], [1, 2, 3, 4, 5, 6])
        self.assertEqual(
            [row.name for row in rows], ["NAS", "PC-1", "SRV", "NAS", "PC-1", "SRV"]
        )
        nas, pc_day1, srv_day1, nas2, pc_day2, _srv2 = rows
        self.assertEqual(nas.first_up.strftime("%H:%M"), "07:00")
        self.assertIsNone(nas.last_down)
        self.assertEqual(pc_day1.first_up.strftime("%H:%M"), "08:05", "первое включение за день")
        self.assertEqual(pc_day1.last_down.strftime("%H:%M"), "18:45", "последнее выключение за день")
        self.assertIsNone(srv_day1.first_up, "переходов не было — ячейка пустая")
        self.assertIsNone(srv_day1.last_down)
        self.assertEqual(pc_day2.first_up.strftime("%H:%M"), "01:15")
        self.assertIsNone(pc_day2.last_down)
        self.assertIsNone(nas2.first_up, "включён ещё с предыдущего дня")
        self.assertIsNone(nas2.last_down)

    def test_network_and_address(self) -> None:
        from netmon.report import report_rows

        storage = make_storage(self)
        self._fill(storage)
        rows = report_rows(storage, self.DAY1.date(), self.DAY1.date(), networks=self._networks())

        by_name = {row.name: row for row in rows}
        self.assertEqual(by_name["PC-1"].network, "Сеть 10")
        self.assertEqual(by_name["PC-1"].address, "10.0.0.1")
        self.assertEqual(by_name["SRV"].network, "Сеть 10", "сеть найдена по адресу")
        self.assertEqual(by_name["SRV"].address, "10.0.0.3")

    def test_current_status(self) -> None:
        from netmon.report import report_rows

        storage = make_storage(self)
        self._fill(storage)
        rows = report_rows(storage, self.DAY1.date(), self.DAY1.date(), networks=self._networks())

        by_name = {row.name: row for row in rows}
        self.assertEqual(by_name["PC-1"].status, "в сети")
        self.assertEqual(by_name["SRV"].status, "недоступен")
        self.assertEqual(by_name["NAS"].status, "нет данных", "узел ещё ни разу не проверялся")

    def test_group_column(self) -> None:
        from netmon.report import report_rows

        storage = make_storage(self)
        self._fill(storage)
        rows = report_rows(storage, self.DAY1.date(), self.DAY1.date(), networks=self._networks())

        by_name = {row.name: row for row in rows}
        self.assertEqual(by_name["PC-1"].group, "ПК")
        self.assertEqual(by_name["NAS"].group, "Сайт")

    def test_empty_period(self) -> None:
        from netmon.report import report_rows

        storage = make_storage(self)
        self.assertEqual(report_rows(storage, self.DAY1.date(), self.DAY2.date()), [])

    def test_has_activity(self) -> None:
        from netmon.report import has_activity, report_rows

        storage = make_storage(self)
        storage.add_host(Host(name="SRV", address="10.0.0.9"))
        rows = report_rows(storage, self.DAY1.date(), self.DAY1.date())
        self.assertEqual(len(rows), 1)
        self.assertFalse(has_activity(rows))

        self._fill(storage)
        self.assertTrue(has_activity(report_rows(storage, self.DAY1.date(), self.DAY1.date())))

    def test_write_xlsx(self) -> None:
        from openpyxl import load_workbook

        from netmon.report import COLUMNS, TITLE, report_rows, write_xlsx

        storage = make_storage(self)
        self._fill(storage)
        rows = report_rows(storage, self.DAY1.date(), self.DAY2.date(), networks=self._networks())
        path = Path(self.tmp.name) / "report.xlsx"
        generated = datetime(2026, 3, 11, 9, 30, 15)
        write_xlsx(rows, path, period="10.03.2026–11.03.2026", generated_at=generated)

        sheet = load_workbook(path).active
        self.assertEqual(sheet["A1"].value, TITLE)
        self.assertIn("Сформирован: 11.03.2026 09:30:15", sheet["A2"].value)
        self.assertIn("Период: 10.03.2026–11.03.2026", sheet["A2"].value)

        header = [sheet.cell(4, column).value for column in range(1, len(COLUMNS) + 1)]
        self.assertEqual(header, list(COLUMNS))
        self.assertEqual(sheet.max_row, 4 + len(rows))
        self.assertEqual(sheet["A5"].value, 1)
        self.assertEqual(sheet["B5"].value.date(), self.DAY1.date())
        self.assertEqual(sheet["C5"].value, "Сайт")
        self.assertEqual(sheet["D5"].value, "Сеть 10")
        self.assertEqual(sheet["E5"].value, "NAS")
        self.assertEqual(sheet["F5"].value, "10.0.0.2")
        self.assertEqual(sheet["G5"].value, "нет данных")
        self.assertEqual(sheet["H5"].value.strftime("%H:%M"), "07:00")
        self.assertIsNone(sheet["I5"].value)
        self.assertEqual(sheet["G6"].value, "в сети", "строка PC-1")
        self.assertEqual(sheet["I6"].value.strftime("%H:%M"), "18:45")
        self.assertIsNone(sheet["H7"].value, "у SRV переходов не было")
        self.assertEqual(sheet.freeze_panes, "A5")


class LoggingTest(unittest.TestCase):
    def test_log_file_next_to_database(self) -> None:
        from netmon.__main__ import _log_file

        self.assertEqual(
            _log_file(Config(database="data/netmon.sqlite3")), Path("data") / "netmon.log"
        )
        self.assertIsNone(_log_file(Config(database=":memory:")))
        self.assertIsNone(_log_file(Config(database="")))


# ---------------------------------------------------------------------- ping


class PingTest(unittest.IsolatedAsyncioTestCase):
    """Главная ловушка: Windows возвращает код 0 и на «узел недоступен»."""

    UNREACHABLE = (
        "\r\nОбмен пакетами с 192.168.124.39 по с 32 байтами данных:\r\n"
        "Ответ от 192.168.124.78: Заданный узел недоступен.\r\n\r\n"
        "Статистика Ping для 192.168.124.39:\r\n"
        "    Пакетов: отправлено = 1, получено = 1, потеряно = 0\r\n"
        "    (0% потерь)\r\n"
    )
    REPLY = (
        "\r\nОбмен пакетами с 192.168.124.1 по с 32 байтами данных:\r\n"
        "Ответ от 192.168.124.1: число байт=32 время<1мс TTL=64\r\n\r\n"
        "Статистика Ping для 192.168.124.1:\r\n"
        "    Пакетов: отправлено = 1, получено = 1, потеряно = 0\r\n"
        "    (0% потерь)\r\n"
    )
    TIMEOUT = (
        "\r\nОбмен пакетами с 192.168.124.222 по с 32 байтами данных:\r\n"
        "Превышен интервал ожидания для запроса.\r\n\r\n"
        "    Пакетов: отправлено = 1, получено = 0, потеряно = 1\r\n"
        "    (100% потерь)\r\n"
    )

    def test_ping_ok_recognises_real_reply(self) -> None:
        from netmon.checks import _ping_ok

        self.assertTrue(_ping_ok(0, self.REPLY))
        self.assertTrue(_ping_ok(0, "64 bytes from 1.1.1.1: icmp_seq=1 ttl=57 time=12.3 ms"))
        # IPv6-вывод Windows: время есть, TTL нет.
        self.assertTrue(_ping_ok(0, "\r\nОтвет от ::1: время<1мс\r\n"))

    def test_ping_ok_rejects_unreachable_with_exit_zero(self) -> None:
        from netmon.checks import _ping_ok

        self.assertFalse(_ping_ok(0, self.UNREACHABLE), "это ответ маршрутизатора, не узла")
        self.assertFalse(_ping_ok(0, self.TIMEOUT))
        self.assertFalse(_ping_ok(1, self.REPLY))

    def test_failure_detail_is_readable(self) -> None:
        from netmon.checks import _ping_detail

        self.assertIn("Заданный узел недоступен", _ping_detail(self.UNREACHABLE, 0))
        self.assertIn("Превышен интервал", _ping_detail(self.TIMEOUT, 1))

    async def test_ping_marks_unreachable_as_down(self) -> None:
        from netmon.checks import ping

        with mock.patch(
            "netmon.checks.run_command", new=mock.AsyncMock(return_value=(0, self.UNREACHABLE))
        ):
            result = await ping("192.168.124.39", 1.0)
        self.assertFalse(result.ok)
        self.assertIn("недоступен", result.detail)

    async def test_ping_marks_reply_as_up(self) -> None:
        from netmon.checks import ping

        with mock.patch(
            "netmon.checks.run_command", new=mock.AsyncMock(return_value=(0, self.REPLY))
        ):
            result = await ping("192.168.124.1", 1.0)
        self.assertTrue(result.ok)
        self.assertEqual(result.latency_ms, 1.0)


# ------------------------------------------------- настройки и сертификаты

class ConfigTest(unittest.TestCase):
    def _write(self, text: str) -> str:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        path = os.path.join(tmp.name, "config.yaml")
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(text)
        return path

    def test_reads_networks_and_ca_bundle(self) -> None:
        from netmon.config import load_config

        path = self._write(
            "telegram:\n"
            "  ca_bundle: certs/ca.pem\n"
            "notify:\n"
            "  window: \"07:00-22:30\"\n"
            "networks:\n"
            "  - name: Сеть 124\n"
            "    cidr: 192.168.124.0/24\n"
        )
        config = load_config(path)
        self.assertEqual(config.telegram.ca_bundle, "certs/ca.pem")
        self.assertEqual(config.notify.window, "07:00-22:30")
        self.assertEqual(config.networks[0].name, "Сеть 124")
        self.assertEqual(config.networks[0].cidr, "192.168.124.0/24")

    def test_bad_cidr_raises(self) -> None:
        from netmon.config import load_config

        path = self._write("networks:\n  - name: N\n    cidr: 300.0.0.0/24\n")
        with self.assertRaises(ValueError):
            load_config(path)

    def test_scan_name_options(self) -> None:
        from netmon.config import load_config

        config = load_config(self._write("scan:\n  resolve_names: false\n  name_timeout: 5\n"))
        self.assertFalse(config.scan.resolve_names)
        self.assertEqual(config.scan.name_timeout, 5.0)

        defaults = load_config(self._write("telegram:\n  token: \"\"\n"))
        self.assertTrue(defaults.scan.resolve_names)
        self.assertEqual(defaults.scan.name_timeout, 2.0)

    def test_source_is_absolute_path(self) -> None:
        from netmon.config import load_config

        config = load_config(self._write("telegram:\n  token: \"\"\n"))
        self.assertTrue(Path(config.source).is_absolute())
        self.assertEqual(Path(config.source).name, "config.yaml")

    def test_down_repeat_minutes(self) -> None:
        from netmon.config import load_config

        config = load_config(self._write("monitor:\n  down_repeat_minutes: 90\n"))
        self.assertEqual(config.monitor.down_repeat_minutes, 90)
        default = load_config(self._write("telegram:\n  token: \"\"\n"))
        self.assertEqual(default.monitor.down_repeat_minutes, 30)


class CertsTest(unittest.TestCase):
    def test_der_to_pem(self) -> None:
        from netmon.certs import der_to_pem

        pem = der_to_pem(b"\x30\x03\x02\x01\x01")
        self.assertTrue(pem.startswith("-----BEGIN CERTIFICATE-----"))
        self.assertIn("-----END CERTIFICATE-----", pem)

    @unittest.skipUnless(hasattr(ssl, "enum_certificates"), "нет системного хранилища (не Windows)")
    def test_build_bundle_is_loadable(self) -> None:
        from netmon.certs import build_bundle

        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        path, added = build_bundle(os.path.join(tmp.name, "ca-bundle.pem"))
        self.assertGreater(added, 0)
        self.assertIn("BEGIN CERTIFICATE", path.read_text(encoding="ascii"))
        # OpenSSL должен принять файл целиком.
        ssl.create_default_context(cafile=str(path))


# ------------------------------------------------------------- сборка бота


class AppBuildTest(unittest.TestCase):
    def setUp(self) -> None:
        # PTB 22 создаёт asyncio.Queue при сборке Application; на Python 3.9
        # ему нужен текущий цикл событий, который могли закрыть другие тесты.
        import asyncio

        try:
            asyncio.get_event_loop()
        except RuntimeError:
            asyncio.set_event_loop(asyncio.new_event_loop())

    def test_commands_and_handlers(self) -> None:
        from netmon.bot import COMMANDS, create_app

        for command in COMMANDS:
            self.assertRegex(command.command, r"^[a-z0-9_]{1,32}$", command.command)

        config = Config()
        config.telegram.token = "123456:TESTTOKEN"
        app = create_app(config, make_storage(self))
        self.assertEqual(len(app.handlers[0]), 20)

        names = [command.command for command in COMMANDS]
        self.assertIn("report", names)
        self.assertLessEqual(
            names.index("report"), 2, "команда должна быть видна в меню без прокрутки"
        )

    def test_help_mentions_existing_commands(self) -> None:
        import re

        from netmon.bot import COMMANDS, HELP_TEXT

        known = {command.command for command in COMMANDS}
        mentioned = set(re.findall(r"(?<!<)/([a-z0-9_]+)", HELP_TEXT))
        unknown = mentioned - known
        self.assertEqual(unknown, set(), f"в справке упомянуты неизвестные команды: {unknown}")


# ------------------------------------------------------- добавление узла

class AddFlowTest(unittest.IsolatedAsyncioTestCase):
    """/add сначала спрашивает категорию, а узел появляется после выбора."""

    def _context(self, storage: Storage, args: list[str]):
        from types import SimpleNamespace

        config = Config()
        config.telegram.admin_ids = ()
        context = SimpleNamespace(
            application=SimpleNamespace(
                bot_data={"config": config, "storage": storage}
            ),
            args=args,
            user_data={},
        )
        return context

    @staticmethod
    def _update(message):
        from types import SimpleNamespace

        return SimpleNamespace(
            message=message,
            effective_user=SimpleNamespace(id=1),
            effective_chat=SimpleNamespace(id=1),
        )

    async def test_site_choice_uses_http(self) -> None:
        from types import SimpleNamespace
        from unittest.mock import AsyncMock

        from netmon.bot import cmd_add, on_add_group

        storage = make_storage(self)
        context = self._context(storage, ["example.com", "https://example.com"])
        message = SimpleNamespace(reply_text=AsyncMock())

        await cmd_add(self._update(message), context)

        self.assertEqual(storage.list_hosts(), [], "узел не должен добавляться до выбора")
        self.assertIn("К какой группе", message.reply_text.await_args.args[0])
        keyboard = message.reply_text.await_args.kwargs["reply_markup"]
        self.assertEqual(
            [button.callback_data for button in keyboard.inline_keyboard[0]],
            ["add_group:pc", "add_group:site"],
        )

        query = SimpleNamespace(
            data="add_group:site",
            answer=AsyncMock(),
            edit_message_text=AsyncMock(),
        )
        callback = SimpleNamespace(
            callback_query=query, effective_user=SimpleNamespace(id=1)
        )
        await on_add_group(callback, context)

        host = storage.get_host("example.com")
        self.assertIsNotNone(host)
        self.assertEqual(host.group, "site")
        self.assertEqual(host.kind, "http", "для сайта без явного типа — HTTP")
        self.assertIn("Сайт", query.edit_message_text.await_args.args[0])

    async def test_pc_choice_keeps_icmp(self) -> None:
        from types import SimpleNamespace
        from unittest.mock import AsyncMock

        from netmon.bot import cmd_add, on_add_group

        storage = make_storage(self)
        context = self._context(storage, ["pc1", "10.0.0.1"])
        message = SimpleNamespace(reply_text=AsyncMock())
        await cmd_add(self._update(message), context)

        query = SimpleNamespace(
            data="add_group:pc",
            answer=AsyncMock(),
            edit_message_text=AsyncMock(),
        )
        callback = SimpleNamespace(
            callback_query=query, effective_user=SimpleNamespace(id=1)
        )
        await on_add_group(callback, context)

        host = storage.get_host("pc1")
        self.assertIsNotNone(host)
        self.assertEqual(host.group, "pc")
        self.assertEqual(host.kind, "icmp")

    async def test_stale_choice_does_nothing(self) -> None:
        from types import SimpleNamespace
        from unittest.mock import AsyncMock

        from netmon.bot import on_add_group

        storage = make_storage(self)
        context = self._context(storage, [])
        query = SimpleNamespace(
            data="add_group:pc",
            answer=AsyncMock(),
            edit_message_text=AsyncMock(),
        )
        callback = SimpleNamespace(
            callback_query=query, effective_user=SimpleNamespace(id=1)
        )
        await on_add_group(callback, context)

        self.assertEqual(storage.list_hosts(), [])
        self.assertIn("устарела", query.edit_message_text.await_args.args[0])


class ErrorHandlerTest(unittest.IsolatedAsyncioTestCase):
    """Сетевые сбои — короткая строка в журнале, без трассировки."""

    async def test_polling_network_error_is_warning(self) -> None:
        from types import SimpleNamespace

        from telegram.error import NetworkError

        from netmon.bot import on_error

        with self.assertLogs("netmon.bot", level="WARNING") as captured:
            await on_error(
                None, SimpleNamespace(error=NetworkError("httpx.ReadError:"))
            )

        record = captured.records[0]
        self.assertEqual(record.levelname, "WARNING")
        self.assertIsNone(record.exc_info, "трассировка для обрыва связи не нужна")
        self.assertIn("ReadError", record.getMessage())

    async def test_reply_network_error_is_warning(self) -> None:
        from types import SimpleNamespace

        from telegram.error import NetworkError

        from netmon.bot import on_error

        with self.assertLogs("netmon.bot", level="WARNING") as captured:
            await on_error(
                SimpleNamespace(), SimpleNamespace(error=NetworkError("Bad Gateway"))
            )

        self.assertIsNone(captured.records[0].exc_info)
        self.assertIn("при ответе", captured.records[0].getMessage())

    async def test_real_error_keeps_traceback(self) -> None:
        from types import SimpleNamespace

        from netmon.bot import on_error

        error = ValueError("boom")
        with self.assertLogs("netmon.bot", level="ERROR") as captured:
            await on_error(SimpleNamespace(), SimpleNamespace(error=error))

        record = captured.records[0]
        self.assertEqual(record.levelname, "ERROR")
        self.assertIsNotNone(record.exc_info)

    async def test_retry_after_is_warning(self) -> None:
        from datetime import timedelta
        from types import SimpleNamespace

        from telegram.error import RetryAfter

        from netmon.bot import on_error

        with self.assertLogs("netmon.bot", level="WARNING") as captured:
            await on_error(
                SimpleNamespace(), SimpleNamespace(error=RetryAfter(timedelta(seconds=7)))
            )

        self.assertIn("7", captured.records[0].getMessage())


# ------------------------------------------------------------- группировка


class GroupingTest(unittest.TestCase):
    def setUp(self) -> None:
        from netmon.bot import _group_by_network

        self.group = _group_by_network
        self.networks = [
            NetworkConfig("Сеть 124", "192.168.124.0/24"),
            NetworkConfig("Сеть 147", "192.168.147.0/24"),
        ]

    def test_grouping_order(self) -> None:
        hosts = [
            Host("b", "192.168.124.1", network="Сеть 124"),
            Host("a", "192.168.147.1", network="Сеть 147"),
            Host("c", "10.0.0.1"),
        ]
        groups = self.group(hosts, self.networks)
        self.assertEqual([title for title, _ in groups], ["Сеть 124", "Сеть 147", "Без сети"])
        self.assertEqual([host.name for host in groups[0][1]], ["b"])

    def test_detect_network_by_address(self) -> None:
        from netmon.bot import _network_for

        self.assertEqual(_network_for("192.168.124.55", self.networks), "Сеть 124")
        self.assertEqual(_network_for("192.168.147.1", self.networks), "Сеть 147")
        self.assertEqual(_network_for("10.0.0.1", self.networks), "")
        self.assertEqual(_network_for("не-адрес", self.networks), "")


if __name__ == "__main__":
    unittest.main()
