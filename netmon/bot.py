"""Telegram-бот: команды и рассылка оповещений."""

from __future__ import annotations

import asyncio
import datetime as dt
import html
import io
import ipaddress
import logging
import os
from pathlib import Path
import re
import time

from telegram import (
    BotCommand,
    ForceReply,
    InlineKeyboardButton,
    InlineKeyboardMarkup,
    Update,
)
from telegram.constants import ParseMode
from telegram.error import NetworkError, RetryAfter, TelegramError
from telegram.ext import (
    Application,
    CallbackQueryHandler,
    CommandHandler,
    ContextTypes,
    Defaults,
    MessageHandler,
    filters,
)

from .checks import check as run_check
from .config import Config, NetworkConfig
from .models import GROUPS, KINDS, Host, group_title, parse_group
from .monitor import Monitor
from .notify import Notifier, format_event
from .report import file_name, has_activity, period_label, report_rows, write_xlsx
from .scan import live_hosts, pick_name, resolve_targets
from .schedule import Clock
from .storage import Storage

log = logging.getLogger("netmon.bot")

COMMANDS = [
    BotCommand("status", "Состояние узлов по сетям"),
    BotCommand("down", "Только недоступные узлы"),
    BotCommand("report", "Отчёт Excel за выбранный период"),
    BotCommand("check", "Проверить сейчас: /check [имя|адрес]"),
    BotCommand("scan", "Найти узлы в подсети: /scan [сеть|CIDR]"),
    BotCommand("scan_add", "Найти и добавить узлы: /scan_add [сеть|CIDR]"),
    BotCommand("add", "Добавить узел: /add имя адрес [icmp|tcp|http] [порт] [интервал]"),
    BotCommand("remove", "Удалить узел: /remove имя"),
    BotCommand("group", "Перевести узел в группу: /group имя пк|сайт"),
    BotCommand("enable", "Включить проверки: /enable имя"),
    BotCommand("disable", "Отключить проверки: /disable имя"),
    BotCommand("mute", "Отключить оповещения"),
    BotCommand("unmute", "Включить оповещения"),
    BotCommand("id", "Показать ID чата и пользователя"),
    BotCommand("settings", "Действующие настройки и файл конфигурации"),
    BotCommand("help", "Справка"),
]

HELP_TEXT = (
    "<b>netmon</b> — мониторинг узлов локальной сети.\n\n"
    "Узлы делятся на группы: <b>ПК</b> и <b>сайты</b>. У них разный интервал\n"
    "проверки (по умолчанию 60 с и 3600 с) — текущие значения в /settings.\n\n"
    "Команды:\n"
    "/status — состояние узлов, сгруппировано по сетям\n"
    "/down — только недоступные узлы\n"
    "/check [имя|адрес] — проверить сейчас (без аргумента — все узлы)\n"
    "/scan [сеть|CIDR] — найти живые узлы в подсети\n"
    "/scan_add [сеть|CIDR] — найти и добавить их в мониторинг\n"
    "/add имя адрес [icmp|tcp|http] [порт] [интервал] — добавить узел (группа выбирается кнопкой)\n"
    "/remove имя — удалить узел\n"
    "/group имя пк|сайт — перевести узел в другую группу\n"
    "/disable имя, /enable имя — пауза и возобновление проверок\n"
    "/mute, /unmute — отключить и включить оповещения\n"
    "/report [дней] или /report ДД.ММ.ГГГГ ДД.ММ.ГГГГ — отчёт Excel за период\n"
    "/id — ID чата и пользователя\n"
    "/settings — какие настройки загружены и из какого файла\n\n"
    "Примеры:\n"
    "<code>/add router 192.168.124.1</code>\n"
    "<code>/add nas 192.168.147.10 tcp 445</code>\n"
    "<code>/scan Склад</code>\n"
    "<code>/report 01.12.2026 05.12.2026</code>\n"
)

# --------------------------------------------------------------------- утилиты


def _is_admin(config: Config, update: Update) -> bool:
    """Проверка прав. Если admin_ids пуст — разрешено всем (удобно в LAN)."""
    admins = config.telegram.admin_ids
    if not admins:
        return True
    user = update.effective_user
    return bool(user and user.id in admins)


def _human_duration(seconds: float) -> str:
    seconds = int(max(0, seconds))
    if seconds < 60:
        return f"{seconds} с"
    minutes, _ = divmod(seconds, 60)
    if minutes < 60:
        return f"{minutes} мин"
    hours, minutes = divmod(minutes, 60)
    if hours < 24:
        return f"{hours} ч {minutes} мин"
    days, hours = divmod(hours, 24)
    return f"{days} д {hours} ч"


def _host_emoji(host: Host) -> str:
    """🟢 доступен, 🟡 доступен, но последняя проверка не прошла, 🔴 недоступен."""
    if host.ok is None:
        return "⚪"
    if not host.ok:
        return "🔴"
    return "🟡" if host.consecutive_failures else "🟢"


def _fmt_host(host: Host, interval: int = 60, flap_threshold: int = 2) -> str:
    title = f"<b>{html.escape(host.name)}</b>"
    # Если узел назван по адресу, не дублируем одно и то же.
    if host.target.strip() != host.name.strip():
        title += f" (<code>{html.escape(host.target)}</code>)"
    line = f"{_host_emoji(host)} {title}"
    extras: list[str] = []
    if host.ok is None:
        extras.append("ещё не проверялся")
    elif host.ok:
        if host.latency is not None:
            extras.append(f"{host.latency:.0f} мс")
        if host.consecutive_failures:
            # Пока не сработал flap_threshold, узел ещё считается доступным,
            # но об этом уже стоит знать.
            extras.append(
                f"нет ответа {host.consecutive_failures} из {max(1, flap_threshold)}"
            )
    else:
        if host.changed_at:
            extras.append(f"недоступен {_human_duration(time.time() - host.changed_at)}")
        if host.detail:
            extras.append(html.escape(host.detail[:120]))
    # Данные устарели — значит, проверки почему-то не идут.
    if host.checked_at and time.time() - host.checked_at > max(180, interval * 3):
        extras.append(f"⚠️ проверок нет {_human_duration(time.time() - host.checked_at)}")
    if not host.enabled:
        extras.append("проверки отключены")
    if extras:
        line += " — " + ", ".join(extras)
    return line


def _live_line(address: str, latency: float | None, name: str) -> str:
    """Строка результата сканирования: адрес, имя и задержка."""
    line = f"  <code>{html.escape(address)}</code>"
    if name:
        line += f" <b>{html.escape(name)}</b>"
    if latency is not None:
        line += f" — {latency:.0f} мс"
    return line


def _status_sort_key(host: Host) -> tuple[int, str]:
    rank = {False: 0, None: 1, True: 2}
    return rank[host.ok], host.name.lower()


def _group_sections(hosts: list[Host]) -> list[tuple[str, list[Host]]]:
    """Узлы по категориям: сначала ПК, затем сайты."""
    sections: list[tuple[str, list[Host]]] = []
    for key in GROUPS:
        items = [host for host in hosts if (host.group or "pc") == key]
        if items:
            sections.append((key, items))
    return sections


def _group_by_network(
    hosts: list[Host], networks: list[NetworkConfig]
) -> list[tuple[str, list[Host]]]:
    """Сгруппировать узлы по сетям в порядке из конфигурации."""
    groups: dict[str, list[Host]] = {}
    for host in hosts:
        groups.setdefault(host.network or "", []).append(host)

    ordered: list[tuple[str, list[Host]]] = []
    for network in networks:
        items = groups.pop(network.name, None)
        if items:
            ordered.append((network.name, items))
    for name in sorted(name for name in groups if name):
        ordered.append((name, groups[name]))
    if "" in groups:
        ordered.append(("Без сети", groups[""]))
    return ordered


# ---------------------------------------------------------------- обработчики


async def cmd_start(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    storage: Storage = context.application.bot_data["storage"]
    clock: Clock = context.application.bot_data["clock"]
    chat = update.effective_chat
    title = chat.title or getattr(chat, "full_name", "") or ""
    created = storage.add_subscriber(chat.id, title)
    prefix = "Вы подписаны на оповещения." if created else "Вы уже подписаны."
    await update.message.reply_text(
        f"{prefix}\nУведомления: {clock.describe()}.\n\n{HELP_TEXT}"
    )


async def cmd_help(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    await update.message.reply_text(HELP_TEXT)


async def cmd_id(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    user = update.effective_user
    await update.message.reply_text(
        f"Чат: <code>{update.effective_chat.id}</code>\n"
        f"Пользователь: <code>{user.id if user else '—'}</code>"
    )


def _settings_text(config: Config, clock: Clock, storage: Storage) -> str:
    """Что реально загружено в бота — чтобы не гадать, какой файл править."""
    monitor = config.monitor
    repeat = (
        f"каждые {monitor.down_repeat_minutes} мин"
        if monitor.down_repeat_minutes
        else "не напоминать"
    )
    networks = (
        ", ".join(f"{item.name} ({item.cidr})" for item in config.networks) or "не заданы"
    )
    return (
        "<b>Настройки, с которыми бот запущен</b>\n"
        f"Файл: <code>{html.escape(config.source or 'config.yaml')}</code>\n"
        "Изменения в файле подхватываются только после перезапуска.\n\n"
        f"Проверка ПК: каждые {monitor.default_interval} с (таймаут {monitor.timeout:g} с)\n"
        f"Проверка сайтов: каждые {monitor.site_interval} с\n"
        f"Тревога после {monitor.flap_threshold} неудач подряд\n"
        f"Повтор о недоступных: {repeat}\n"
        f"Уведомления: {clock.describe()}\n"
        f"Сети: {html.escape(networks)}\n"
        f"Узлов в базе: {len(storage.list_hosts())}\n"
        f"База: <code>{html.escape(str(storage.path.resolve()))}</code>"
    )


async def cmd_settings(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    config: Config = context.application.bot_data["config"]
    storage: Storage = context.application.bot_data["storage"]
    clock: Clock = context.application.bot_data["clock"]
    await update.message.reply_text(_settings_text(config, clock, storage))


REPORT_MAX_DAYS = 366

#: Дата в формате ДД.ММ.ГГГГ, ДД.ММ.ГГ, ДД/ММ/ГГГГ или ГГГГ-ММ-ДД.
_REPORT_DATE = r"(?:\d{1,2}[.\-/]\d{1,2}[.\-/]\d{2,4}|\d{4}-\d{2}-\d{2})"

_REPORT_DATE_RE = re.compile(r"^(\d{1,2})[.\-/](\d{1,2})[.\-/](\d{2}|\d{4})$")

_REPORT_RANGE_RE = re.compile(
    rf"^({_REPORT_DATE})\s*(?:\.\.|[-—–])\s*({_REPORT_DATE})$"
)

_REPORT_USAGE = (
    "Формат: /report [дней] или /report ДД.ММ.ГГГГ ДД.ММ.ГГГГ\n"
    "Например: /report 7 — за 7 дней, "
    "/report 01.12.2026 05.12.2026 — за период."
)


def parse_report_date(text: str) -> dt.date | None:
    """Разобрать дату отчёта: ДД.ММ.ГГГГ (в том числе с «/» или «-»)."""
    value = (text or "").strip()
    match = _REPORT_DATE_RE.match(value)
    if match:
        day, month, year = (int(part) for part in match.groups())
        if year < 100:
            year += 2000
        try:
            return dt.date(year, month, day)
        except ValueError:
            return None
    try:
        return dt.date.fromisoformat(value)
    except ValueError:
        return None


def parse_period_args(
    args: list[str], today: dt.date
) -> tuple[dt.date, dt.date] | str:
    """Разобрать аргументы /report: число дней, дата или две даты.

    Возвращает границы периода включительно или текст ошибки для пользователя.
    """
    words = [
        word
        for word in (arg.strip() for arg in args)
        if word and word.lower() not in ("с", "по", "from", "to")
    ]
    if not words:
        return today, today

    if len(words) == 1 and words[0].isdigit():
        days = max(1, min(int(words[0]), REPORT_MAX_DAYS))
        return today - dt.timedelta(days=days - 1), today

    if len(words) == 1:
        # «01.12.2026-05.12.2026» или «01.12.2026..05.12.2026».
        match = _REPORT_RANGE_RE.match(words[0])
        if match:
            words = [match.group(1), match.group(2)]

    if len(words) == 1:
        single = parse_report_date(words[0])
        if single is None:
            return _REPORT_USAGE
        start = end = single
    elif len(words) == 2:
        start, end = parse_report_date(words[0]), parse_report_date(words[1])
        if start is None or end is None:
            return _REPORT_USAGE
    else:
        return _REPORT_USAGE

    if end < start:
        return (
            f"Конечная дата ({end:%d.%m.%Y}) раньше начальной "
            f"({start:%d.%m.%Y})."
        )
    if end > today:
        return f"Конечная дата позже сегодняшней. Укажите дату не позже {today:%d.%m.%Y}."
    if (end - start).days + 1 > REPORT_MAX_DAYS:
        return f"Максимальный период отчёта — {REPORT_MAX_DAYS} дней."
    return start, end


def _report_keyboard() -> InlineKeyboardMarkup:
    """Кнопки быстрого выбора периода отчёта."""
    return InlineKeyboardMarkup(
        [
            [
                InlineKeyboardButton("Сегодня", callback_data="report:today"),
                InlineKeyboardButton("Вчера", callback_data="report:yesterday"),
            ],
            [
                InlineKeyboardButton("7 дней", callback_data="report:7"),
                InlineKeyboardButton("30 дней", callback_data="report:30"),
            ],
            [InlineKeyboardButton("📅 Свой период", callback_data="report:custom")],
        ]
    )


async def _send_report(
    message,
    storage: Storage,
    config: Config,
    clock: Clock,
    start: dt.date,
    end: dt.date,
) -> None:
    """Собрать отчёт за период и отправить его файлом .xlsx."""
    rows = report_rows(storage, start, end, clock.timezone, config.networks)
    if not has_activity(rows):
        await message.reply_text(
            f"За {period_label(start, end)} включений и выключений не зафиксировано.\n"
            "История ведётся с момента запуска этой версии."
        )
        return

    buffer = io.BytesIO()
    now = clock.moment()
    try:
        write_xlsx(rows, buffer, period=period_label(start, end), generated_at=now)
    except ImportError:
        await message.reply_text(
            "Для отчётов нужен пакет openpyxl:\n<code>pip install openpyxl</code>"
        )
        return
    buffer.seek(0)
    transitions = sum(1 for row in rows if row.first_up or row.last_down)
    await message.reply_document(
        document=buffer,
        filename=file_name(start, end),
        caption=(
            f"Отчёт {period_label(start, end)}: строк {len(rows)}, "
            f"переходов {transitions}\nСформирован {now:%d.%m.%Y %H:%M}"
        ),
    )


async def cmd_report(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    """Отчёт в Excel: первое включение и последнее выключение по дням."""
    config: Config = context.application.bot_data["config"]
    storage: Storage = context.application.bot_data["storage"]
    clock: Clock = context.application.bot_data["clock"]

    if not context.args:
        await update.message.reply_text(
            "За какой период сформировать отчёт?",
            reply_markup=_report_keyboard(),
        )
        return

    period = parse_period_args(context.args, clock.moment().date())
    if isinstance(period, str):
        await update.message.reply_text(period)
        return
    start, end = period
    await _send_report(update.message, storage, config, clock, start, end)


async def on_report_period(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    """Обработать кнопки выбора периода отчёта."""
    query = update.callback_query
    await query.answer()
    config: Config = context.application.bot_data["config"]
    storage: Storage = context.application.bot_data["storage"]
    clock: Clock = context.application.bot_data["clock"]
    action = (query.data or "").split(":", 1)[-1]
    today = clock.moment().date()

    if action == "custom":
        context.user_data["report_period"] = {"step": "start"}
        await query.edit_message_text(
            "Введите начальную дату в формате ДД.ММ.ГГГГ, например 01.12.2026.\n"
            "Отмена — отправьте слово «отмена».",
            reply_markup=ForceReply(selective=True),
        )
        return

    if action == "today":
        start = end = today
    elif action == "yesterday":
        start = end = today - dt.timedelta(days=1)
    else:
        try:
            days = int(action)
        except ValueError:
            days = 1
        days = max(1, min(days, REPORT_MAX_DAYS))
        start = today - dt.timedelta(days=days - 1)
        end = today

    await query.edit_message_text(f"Период: {period_label(start, end)}")
    await _send_report(query.message, storage, config, clock, start, end)


async def on_report_date(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    """Принять начальную и конечную дату для отчёта за свой период."""
    state = context.user_data.get("report_period")
    message = update.message
    if not state or message is None:
        return

    text = (message.text or "").strip()
    if text.lower() in ("отмена", "cancel"):
        context.user_data.pop("report_period", None)
        await message.reply_text("Формирование отчёта отменено.")
        return

    config: Config = context.application.bot_data["config"]
    storage: Storage = context.application.bot_data["storage"]
    clock: Clock = context.application.bot_data["clock"]
    today = clock.moment().date()

    value = parse_report_date(text)
    if value is None:
        await message.reply_text(
            "Не понял дату. Введите её в формате ДД.ММ.ГГГГ, например 05.12.2026.\n"
            "Отмена — слово «отмена»."
        )
        return
    if value > today:
        await message.reply_text(
            f"Дата позже сегодняшней. Введите дату не позже {today:%d.%m.%Y}."
        )
        return

    if state.get("step") != "end":
        state["step"] = "end"
        state["start"] = value
        await message.reply_text(
            f"Начало периода: {value:%d.%m.%Y}.\n"
            "Теперь введите конечную дату (ДД.ММ.ГГГГ) — или «отмена».",
            reply_markup=ForceReply(selective=True),
        )
        return

    start = state["start"]
    if value < start:
        await message.reply_text(
            f"Конечная дата раньше начальной ({start:%d.%m.%Y}). "
            "Введите конечную дату ещё раз — или «отмена»."
        )
        return
    if (value - start).days + 1 > REPORT_MAX_DAYS:
        await message.reply_text(f"Максимальный период отчёта — {REPORT_MAX_DAYS} дней.")
        return

    context.user_data.pop("report_period", None)
    await _send_report(message, storage, config, clock, start, value)


async def cmd_status(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    config: Config = context.application.bot_data["config"]
    storage: Storage = context.application.bot_data["storage"]
    clock: Clock = context.application.bot_data["clock"]

    hosts = storage.list_hosts()
    if not hosts:
        await update.message.reply_text(
            "Список узлов пуст. Добавьте узел: /add имя адрес,\n"
            "или найдите узлы в подсети: /scan_add " + (config.networks[0].cidr if config.networks else "192.168.1.0/24")
        )
        return

    down = sum(1 for host in hosts if host.ok is False)
    known = [host for host in hosts if host.ok is not None]
    pc_count = sum(1 for host in hosts if (host.group or "pc") == "pc")
    blocks = [
        f"Узлов: {len(hosts)} (ПК {pc_count}, сайтов {len(hosts) - pc_count}), "
        f"доступно {len(known) - down} из {len(known)}, проблемных {down}"
        f"\n{_freshness_line(hosts, config.monitor.default_interval)}"
        f"\nУведомления: {clock.describe()}"
    ]
    for key, items in _group_sections(sorted(hosts, key=_status_sort_key)):
        icon = "🖥" if key == "pc" else "🌐"
        blocks.append(f"<b>{icon} {group_title(key)}</b> ({len(items)})")
        if key == "pc":
            # Внутри ПК сохраняем разбивку по сетям.
            for title, net_items in _group_by_network(items, config.networks):
                lines = "\n".join(
                    _fmt_host(host, config.host_interval(host), config.monitor.flap_threshold)
                    for host in net_items
                )
                blocks.append(f"<b>Сеть: {html.escape(title)}</b> ({len(net_items)})\n{lines}")
        else:
            lines = "\n".join(
                _fmt_host(host, config.host_interval(host), config.monitor.flap_threshold)
                for host in items
            )
            blocks.append(lines)
    await update.message.reply_text("\n\n".join(blocks))


def _freshness_line(hosts: list[Host], default_interval: int) -> str:
    """Строка о том, когда узлы проверяли в последний раз."""
    moments = [host.checked_at for host in hosts if host.checked_at]
    if not moments:
        return "⚠️ Проверок ещё не было"
    ago = max(0.0, time.time() - max(moments))
    if ago > max(180, default_interval * 3):
        return (
            f"⚠️ Проверки не выполняются: последняя {_human_duration(ago)} назад. "
            "Бот запущен?"
        )
    return f"Проверки идут, последняя {_human_duration(ago)} назад"


async def cmd_down(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    config: Config = context.application.bot_data["config"]
    storage: Storage = context.application.bot_data["storage"]
    hosts = [host for host in storage.list_hosts() if host.ok is False]
    if not hosts:
        await update.message.reply_text("🔴 Недоступных узлов нет.")
        return
    blocks: list[str] = []
    for key, items in _group_sections(sorted(hosts, key=lambda host: host.name.lower())):
        icon = "🖥" if key == "pc" else "🌐"
        lines = "\n".join(
            _fmt_host(host, config.host_interval(host), config.monitor.flap_threshold)
            for host in items
        )
        blocks.append(f"<b>{icon} {group_title(key)}</b> ({len(items)})\n{lines}")
    await update.message.reply_text("\n\n".join(blocks))


async def cmd_check(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    config: Config = context.application.bot_data["config"]
    storage: Storage = context.application.bot_data["storage"]
    monitor: Monitor = context.application.bot_data["monitor"]

    if context.args:
        target = context.args[0]
        host = storage.find_host(target)
        if host is None:
            result = await run_check(Host(name=target, address=target), config.monitor.timeout)
            suffix = " (icmp, без сохранения)"
        else:
            result = await monitor.probe_now(host)
            suffix = ""
        emoji = "🟢" if result.ok else "🔴"
        detail = f"{result.latency_ms:.0f} мс" if result.latency_ms is not None else result.detail
        await update.message.reply_text(
            f"{emoji} <b>{html.escape(target)}</b>{suffix} — {html.escape(str(detail))}"
        )
        return

    hosts = storage.list_hosts(enabled_only=True)
    if not hosts:
        await update.message.reply_text("Проверять нечего: список узлов пуст.")
        return
    results = await asyncio.gather(*(monitor.probe_now(host) for host in hosts))
    lines = []
    for host, result in zip(hosts, results):
        emoji = "🟢" if result.ok else "🔴"
        detail = f"{result.latency_ms:.0f} мс" if result.latency_ms is not None else result.detail
        lines.append(f"{emoji} <b>{html.escape(host.name)}</b> — {html.escape(str(detail))}")
    await update.message.reply_text(f"Проверено узлов: {len(hosts)}\n\n" + "\n".join(lines))


async def cmd_add(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    config: Config = context.application.bot_data["config"]
    storage: Storage = context.application.bot_data["storage"]
    if not _is_admin(config, update):
        await update.message.reply_text("Недостаточно прав для изменения списка узлов.")
        return

    args = context.args or []
    if len(args) < 2:
        await update.message.reply_text(
            "Использование: <code>/add имя адрес [icmp|tcp|http] [порт] [интервал]</code>\n"
            "Пример: <code>/add nas 192.168.147.10 tcp 445</code>"
        )
        return

    name, address = args[0], args[1]
    kind = args[2].lower() if len(args) > 2 else "icmp"
    if kind not in KINDS:
        await update.message.reply_text(f"Тип проверки должен быть одним из: {', '.join(KINDS)}")
        return

    try:
        port = int(args[3]) if len(args) > 3 else None
        interval = int(args[4]) if len(args) > 4 else None
    except ValueError:
        await update.message.reply_text("Порт и интервал должны быть целыми числами.")
        return

    if kind == "tcp" and not port:
        await update.message.reply_text("Для типа tcp обязательно укажите порт.")
        return
    if interval is not None and interval < 5:
        await update.message.reply_text("Минимальный интервал проверки — 5 секунд.")
        return

    network = _network_for(address, config.networks)
    context.user_data["pending_add"] = {
        "name": name,
        "address": address,
        "kind": kind,
        "port": port,
        "interval": interval,
        "network": network,
        "kind_given": len(args) > 2,
        "at": time.time(),
    }
    details = f"проверка: {kind}"
    if network:
        details += f", сеть: {network}"
    await update.message.reply_text(
        f"Узел <b>{html.escape(name)}</b> (<code>{html.escape(address)}</code>), {details}.\n"
        "К какой группе отнести?",
        reply_markup=_group_keyboard(),
    )


def _group_keyboard() -> InlineKeyboardMarkup:
    """Кнопки выбора категории при добавлении узла."""
    return InlineKeyboardMarkup(
        [
            [
                InlineKeyboardButton("🖥 ПК", callback_data="add_group:pc"),
                InlineKeyboardButton("🌐 Сайт", callback_data="add_group:site"),
            ]
        ]
    )


async def on_add_group(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    """Пользователь выбрал группу для только что добавленного узла."""
    query = update.callback_query
    await query.answer()
    group = (query.data or "").split(":", 1)[-1]
    pending = context.user_data.pop("pending_add", None)
    if not pending:
        await query.edit_message_text("Заявка устарела. Начните заново: /add имя адрес")
        return
    if time.time() - pending["at"] > 600:
        await query.edit_message_text("Прошло больше 10 минут. Начните заново: /add имя адрес")
        return
    if group not in GROUPS:
        await query.edit_message_text("Неизвестная группа. Начните заново: /add имя адрес")
        return

    config: Config = context.application.bot_data["config"]
    storage: Storage = context.application.bot_data["storage"]
    kind = pending["kind"]
    if group == "site" and not pending["kind_given"] and kind == "icmp":
        # Сайт по умолчанию проверяем по HTTP, а не пингом.
        kind = "http"
    host = Host(
        name=pending["name"],
        address=pending["address"],
        kind=kind,
        port=pending["port"],
        interval=pending["interval"],
        network=pending["network"],
        group=group,
    )
    storage.add_host(host)
    suffix = f", сеть: {pending['network']}" if pending["network"] else ""
    await query.edit_message_text(
        f"Узел добавлен: <b>{html.escape(host.name)}</b> (<code>{html.escape(host.address)}</code>)\n"
        f"Группа: {group_title(group, plural=False)}, проверка: {kind}{html.escape(suffix)}, "
        f"интервал: {config.host_interval(host)} с"
    )


async def cmd_group(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    """Перевести существующий узел в другую группу."""
    config: Config = context.application.bot_data["config"]
    storage: Storage = context.application.bot_data["storage"]
    if not _is_admin(config, update):
        await update.message.reply_text("Недостаточно прав.")
        return
    args = context.args or []
    if len(args) < 2:
        await update.message.reply_text("Использование: <code>/group имя пк|сайт</code>")
        return
    name, raw_group = args[0], args[1]
    group = parse_group(raw_group)
    if group is None:
        await update.message.reply_text("Группа: <code>пк</code> или <code>сайт</code>.")
        return
    host = storage.get_host(name)
    if host is None:
        await update.message.reply_text(f"Узел <b>{html.escape(name)}</b> не найден.")
        return
    storage.set_group(host.name, group)
    host.group = group
    await update.message.reply_text(
        f"Узел <b>{html.escape(host.name)}</b> теперь в группе «{group_title(group)}», "
        f"проверка каждые {config.host_interval(host)} с."
    )


def _network_for(address: str, networks: list[NetworkConfig]) -> str:
    """Определить сеть по адресу узла."""
    try:
        ip = ipaddress.ip_address(address.strip())
    except ValueError:
        return ""
    for network in networks:
        candidate = ipaddress.ip_network(network.cidr, strict=False)
        if ip in candidate:
            return network.name
    return ""


async def cmd_remove(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    config: Config = context.application.bot_data["config"]
    storage: Storage = context.application.bot_data["storage"]
    if not _is_admin(config, update):
        await update.message.reply_text("Недостаточно прав.")
        return
    if not context.args:
        await update.message.reply_text("Использование: <code>/remove имя</code>")
        return
    name = context.args[0]
    if storage.remove_host(name):
        await update.message.reply_text(f"Узел <b>{html.escape(name)}</b> удалён.")
    else:
        await update.message.reply_text(f"Узел <b>{html.escape(name)}</b> не найден.")


async def _toggle(update: Update, context: ContextTypes.DEFAULT_TYPE, enabled: bool) -> None:
    config: Config = context.application.bot_data["config"]
    storage: Storage = context.application.bot_data["storage"]
    if not _is_admin(config, update):
        await update.message.reply_text("Недостаточно прав.")
        return
    if not context.args:
        await update.message.reply_text("Укажите имя узла.")
        return
    name = context.args[0]
    if storage.set_enabled(name, enabled):
        state = "включены" if enabled else "отключены"
        await update.message.reply_text(f"Проверки узла <b>{html.escape(name)}</b> {state}.")
    else:
        await update.message.reply_text(f"Узел <b>{html.escape(name)}</b> не найден.")


async def cmd_enable(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    await _toggle(update, context, True)


async def cmd_disable(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    await _toggle(update, context, False)


async def cmd_mute(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    storage: Storage = context.application.bot_data["storage"]
    storage.set_notify(update.effective_chat.id, False)
    await update.message.reply_text("Оповещения отключены. Вернуть: /unmute")


async def cmd_unmute(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    storage: Storage = context.application.bot_data["storage"]
    storage.add_subscriber(update.effective_chat.id, update.effective_chat.title or "")
    storage.set_notify(update.effective_chat.id, True)
    await update.message.reply_text("Оповещения включены.")


async def _resolve(
    update: Update, config: Config, args: list[str]
) -> list[tuple[str, str, str]] | None:
    if not config.networks and not args:
        await update.message.reply_text(
            "В config.yaml не заданы сети (раздел networks) и не указан CIDR.\n"
            "Пример: <code>/scan 192.168.124.0/24</code>"
        )
        return None
    targets, unknown = resolve_targets(config.networks, args)
    if unknown:
        await update.message.reply_text(
            "Не понял: " + ", ".join(html.escape(item) for item in unknown) +
            "\nУкажите имя сети из config.yaml или CIDR, например 192.168.124.0/24"
        )
        return None
    if not targets:
        await update.message.reply_text("Нет сетей для сканирования.")
        return None
    return targets


async def cmd_scan(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    config: Config = context.application.bot_data["config"]
    targets = await _resolve(update, config, context.args or [])
    if targets is None:
        return

    await update.message.reply_text(
        "🔍 Сканирую: " + ", ".join(f"{html.escape(title)} ({cidr})" for title, cidr, _ in targets)
    )
    blocks = []
    for title, cidr, _network in targets:
        live, total = await live_hosts(
            cidr,
            config.scan.timeout,
            config.scan.workers,
            config.scan.max_hosts,
            names=config.scan.resolve_names,
            name_timeout=config.scan.name_timeout,
        )
        if live:
            shown = "\n".join(_live_line(*item) for item in live[:60])
            if len(live) > 60:
                shown += f"\n  … и ещё {len(live) - 60}"
        else:
            shown = "  живых узлов не найдено"
        blocks.append(
            f"<b>{html.escape(title)}</b> ({cidr}): живых {len(live)} из {total}\n{shown}"
        )
    await update.message.reply_text("\n\n".join(blocks))


async def cmd_scan_add(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    config: Config = context.application.bot_data["config"]
    storage: Storage = context.application.bot_data["storage"]
    if not _is_admin(config, update):
        await update.message.reply_text("Недостаточно прав.")
        return

    targets = await _resolve(update, config, context.args or [])
    if targets is None:
        return

    await update.message.reply_text(
        "🔍 Сканирую и добавляю: " + ", ".join(cidr for _title, cidr, _n in targets)
    )
    added_total = 0
    renamed_total = 0
    blocks = []
    for title, cidr, network in targets:
        live, total = await live_hosts(
            cidr,
            config.scan.timeout,
            config.scan.workers,
            config.scan.max_hosts,
            names=config.scan.resolve_names,
            name_timeout=config.scan.name_timeout,
        )
        added_names: list[str] = []
        renamed = 0
        for address, _latency, name in live:
            existing = storage.find_host(address)
            if existing is not None:
                # Узел уже под мониторингом: уточним имя, если он назван по адресу.
                if name and existing.name == existing.address:
                    candidate = pick_name(storage, name, address)
                    if candidate != existing.name and storage.rename_host(existing.name, candidate):
                        renamed += 1
                continue
            host_name = pick_name(storage, name, address)
            storage.add_host(
                Host(name=host_name, address=address, network=network, group="pc")
            )
            added_names.append(host_name)
            added_total += 1
        renamed_total += renamed
        shown = ""
        if added_names:
            shown = "\n  " + ", ".join(html.escape(item) for item in added_names[:25])
            if len(added_names) > 25:
                shown += f" … и ещё {len(added_names) - 25}"
        blocks.append(
            f"<b>{html.escape(title)}</b> ({cidr}): найдено {len(live)} из {total}, "
            f"добавлено {len(added_names)}, уточнено имён {renamed}{shown}"
        )

    summary = f"\n\nВсего добавлено: {added_total}"
    if renamed_total:
        summary += f", уточнено имён: {renamed_total}"
    await update.message.reply_text("\n".join(blocks) + summary)


async def on_error(update: object, context: ContextTypes.DEFAULT_TYPE) -> None:
    """Ошибки опроса Telegram и обработчиков команд.

    Обрывы связи (httpx.ReadError, 502, таймауты) — не сбой бота: клиент
    повторяет запрос сам, поэтому в журнал пишется одна строка без
    трассировки. Настоящие ошибки логируются с трассировкой.
    """
    error = context.error
    if isinstance(error, NetworkError):
        if update is None:
            log.warning("Сбой связи с Telegram при опросе: %s — повторяю автоматически", error)
        else:
            log.warning("Сбой связи с Telegram при ответе: %s", error)
        return
    if isinstance(error, RetryAfter):
        retry = error.retry_after
        seconds = int(retry.total_seconds()) if hasattr(retry, "total_seconds") else int(retry)
        log.warning("Telegram просит подождать %s с перед отправкой", seconds)
        return
    log.error("Ошибка при обработке обновления", exc_info=error)


# ------------------------------------------------------------------ сборка


async def _supervise_monitor(monitor: Monitor) -> None:
    """Держать цикл мониторинга живым: если он упадёт, перезапустить."""
    while True:
        try:
            await monitor.run()
            return
        except asyncio.CancelledError:
            raise
        except Exception:  # noqa: BLE001 - мониторинг важнее падения задачи
            log.exception("Монитор остановился из-за ошибки, перезапуск через 5 с")
            await asyncio.sleep(5)


async def _post_init(app: Application) -> None:
    config: Config = app.bot_data["config"]
    storage: Storage = app.bot_data["storage"]
    clock = Clock(config.notify.window, config.notify.timezone)

    notifier = Notifier(app, storage, clock)
    monitor = Monitor(storage, config, on_event=notifier, on_tick=notifier.tick)
    app.bot_data["clock"] = clock
    app.bot_data["notifier"] = notifier
    app.bot_data["monitor"] = monitor
    app.bot_data["monitor_task"] = asyncio.create_task(
        _supervise_monitor(monitor), name="netmon-monitor"
    )

    log.info("Окно уведомлений: %s", clock.describe())
    log.info(
        "Узлов под наблюдением: %s (ПК: %s с, сайты: %s с, порог %s)",
        len(storage.list_hosts(enabled_only=True)),
        config.monitor.default_interval,
        config.monitor.site_interval,
        config.monitor.flap_threshold,
    )
    try:
        await app.bot.set_my_commands(COMMANDS)
    except TelegramError as exc:
        log.warning("Не удалось установить список команд: %s", exc)


async def _post_shutdown(app: Application) -> None:
    monitor: Monitor | None = app.bot_data.get("monitor")
    task: asyncio.Task | None = app.bot_data.get("monitor_task")
    if monitor:
        monitor.stop()
    if task:
        try:
            await asyncio.wait_for(task, timeout=5)
        except (asyncio.TimeoutError, asyncio.CancelledError):
            task.cancel()


def _resolve_ca_bundle(setting: str) -> str:
    """Путь к PEM-набору доверенных ЦС или пустая строка."""
    if not setting:
        return ""
    if setting.lower() == "auto":
        from .certs import DEFAULT_BUNDLE, build_bundle

        path, added = build_bundle(DEFAULT_BUNDLE)
        log.info("Собран набор сертификатов: %s (системных корней: %s)", path, added)
        return str(path)
    return str(Path(setting).expanduser())


def create_app(config: Config, storage: Storage) -> Application:
    from telegram.request import HTTPXRequest

    defaults = Defaults(parse_mode=ParseMode.HTML)
    builder = Application.builder().token(config.telegram.token).defaults(defaults)

    ca_bundle = _resolve_ca_bundle(config.telegram.ca_bundle)
    if ca_bundle:
        if Path(ca_bundle).is_file():
            # Доверяем корпоративному прокси: httpx получает свой набор ЦС.
            builder = builder.request(
                HTTPXRequest(httpx_kwargs={"verify": ca_bundle})
            ).get_updates_request(HTTPXRequest(httpx_kwargs={"verify": ca_bundle}))
            log.info("Дополнительный набор сертификатов: %s", ca_bundle)
        else:
            log.warning("Файл ca_bundle не найден: %s — продолжаю с системным набором", ca_bundle)

    if config.telegram.api_base:
        root = config.telegram.api_base.rstrip("/")
        if root.endswith("/bot"):
            root = root[: -len("/bot")]
        builder = builder.base_url(f"{root}/bot").base_file_url(f"{root}/file/bot")
        log.info("Используется локальный Telegram Bot API: %s", root)

    app = builder.post_init(_post_init).post_shutdown(_post_shutdown).build()
    app.bot_data["config"] = config
    app.bot_data["storage"] = storage

    app.add_handler(CommandHandler("start", cmd_start))
    app.add_handler(CommandHandler("help", cmd_help))
    app.add_handler(CommandHandler("id", cmd_id))
    app.add_handler(CommandHandler("settings", cmd_settings))
    app.add_handler(CommandHandler("report", cmd_report))
    app.add_handler(CallbackQueryHandler(on_report_period, pattern=r"^report:"))
    app.add_handler(CommandHandler(["status", "list", "hosts"], cmd_status))
    app.add_handler(CommandHandler("down", cmd_down))
    app.add_handler(CommandHandler(["check", "test"], cmd_check))
    app.add_handler(CommandHandler("scan", cmd_scan))
    app.add_handler(CommandHandler(["scan_add", "scanadd"], cmd_scan_add))
    app.add_handler(CommandHandler("add", cmd_add))
    app.add_handler(CommandHandler(["remove", "del"], cmd_remove))
    app.add_handler(CommandHandler("group", cmd_group))
    app.add_handler(CallbackQueryHandler(on_add_group, pattern=r"^add_group:"))
    app.add_handler(CommandHandler("enable", cmd_enable))
    app.add_handler(CommandHandler(["disable", "pause"], cmd_disable))
    app.add_handler(CommandHandler("mute", cmd_mute))
    app.add_handler(CommandHandler("unmute", cmd_unmute))
    app.add_handler(MessageHandler(filters.TEXT & ~filters.COMMAND, on_report_date))
    app.add_error_handler(on_error)
    return app


def run(config: Config) -> None:
    storage = Storage(config.database)
    added = storage.seed(config.seed_hosts)
    if added:
        log.info("Из конфигурации добавлено узлов: %s", added)
    backfilled = storage.backfill_events()
    if backfilled:
        log.info("История включений/выключений заполнена по текущему состоянию: %s", backfilled)
    app = create_app(config, storage)
    log.info(
        "Бот запущен (pid %s), база: %s", os.getpid(), storage.path
    )
    try:
        app.run_polling(allowed_updates=Update.ALL_TYPES, close_loop=False)
    finally:
        storage.close()
        log.info("Бот остановлен")
