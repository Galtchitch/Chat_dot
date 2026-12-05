"""Отчёт «включения и выключения узлов» в формате Excel (.xlsx)."""

from __future__ import annotations

import datetime as dt
import ipaddress
from pathlib import Path
from typing import Any, BinaryIO, List, NamedTuple, Optional, Sequence

from .models import group_title
from .storage import Storage

TITLE = "Отчёт по включениям и выключениям узлов"

COLUMNS = (
    "№",
    "Дата",
    "Группа",
    "Сеть",
    "Имя компьютера",
    "IP",
    "Текущий статус",
    "Первое включение",
    "Последнее выключение",
)

STATUS_ONLINE = "в сети"
STATUS_DOWN = "недоступен"
STATUS_UNKNOWN = "нет данных"


class Row(NamedTuple):
    """Строка отчёта: день и узел."""

    number: int
    date: dt.date
    group: str
    network: str
    name: str
    address: str
    status: str
    first_up: Optional[dt.datetime]
    last_down: Optional[dt.datetime]


def status_label(ok: Optional[bool]) -> str:
    """Текущее состояние узла человеческим языком."""
    if ok is True:
        return STATUS_ONLINE
    if ok is False:
        return STATUS_DOWN
    return STATUS_UNKNOWN


def network_name(address: str, networks: Sequence[Any] | None = None) -> str:
    """Название сети для адреса: по списку сетей из конфигурации."""
    if not networks:
        return ""
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return ""
    for network in networks:
        try:
            if ip in ipaddress.ip_network(network.cidr, strict=False):
                return network.name
        except ValueError:
            continue
    return ""


def report_rows(
    storage: Storage,
    start: dt.date,
    end: dt.date,
    tz: dt.tzinfo | None = None,
    networks: Sequence[Any] | None = None,
) -> List[Row]:
    """Собрать строки отчёта за период ``start``…``end`` включительно.

    В таблицу попадают все узлы на каждый день периода: так отчёт остаётся
    полным, а не «только те, кто в этот день включался». Для каждого дня
    берётся первое включение и последнее выключение. Пустая ячейка означает,
    что перехода в этот день не было: узел был включён (или выключен) ещё
    с предыдущего дня.
    """
    if end < start:
        raise ValueError("Дата начала позже даты окончания")

    since = dt.datetime.combine(start, dt.time.min, tzinfo=tz).timestamp()
    until = dt.datetime.combine(end + dt.timedelta(days=1), dt.time.min, tzinfo=tz).timestamp()

    first_up: dict[tuple[dt.date, str], dt.datetime] = {}
    last_down: dict[tuple[dt.date, str], dt.datetime] = {}

    hosts = {host.name: host for host in storage.list_hosts()}
    names = set(hosts)
    for at, name, kind in storage.list_events(since, until):
        names.add(name)
        moment = dt.datetime.fromtimestamp(at, tz)
        key = (moment.date(), name)
        if kind == "up" and key not in first_up:
            first_up[key] = moment
        elif kind == "down":
            last_down[key] = moment

    rows: List[Row] = []
    day = start
    while day <= end:
        for name in sorted(names):
            host = hosts.get(name)
            address = host.address if host else ""
            network = (host.network if host else "") or network_name(address, networks)
            rows.append(
                Row(
                    number=len(rows) + 1,
                    date=day,
                    group=group_title(host.group, plural=False) if host else "",
                    network=network,
                    name=name,
                    address=address,
                    status=status_label(host.ok) if host else "",
                    first_up=first_up.get((day, name)),
                    last_down=last_down.get((day, name)),
                )
            )
        day += dt.timedelta(days=1)
    return rows


def has_activity(rows: List[Row]) -> bool:
    """Есть ли в отчёте хотя бы один зафиксированный переход."""
    return any(row.first_up or row.last_down for row in rows)


def period_label(start: dt.date, end: dt.date) -> str:
    if start == end:
        return start.strftime("%d.%m.%Y")
    return f"{start.strftime('%d.%m.%Y')}–{end.strftime('%d.%m.%Y')}"


def file_name(start: dt.date, end: dt.date) -> str:
    if start == end:
        return f"netmon-{start:%Y-%m-%d}.xlsx"
    return f"netmon-{start:%Y-%m-%d}_{end:%Y-%m-%d}.xlsx"


def write_xlsx(
    rows: List[Row],
    target: str | Path | BinaryIO,
    period: str = "",
    generated_at: dt.datetime | None = None,
) -> Any:
    """Записать отчёт в .xlsx. ``target`` — путь или файловый объект."""
    from openpyxl import Workbook
    from openpyxl.styles import Alignment, Border, Font, PatternFill, Side
    from openpyxl.utils import get_column_letter

    workbook = Workbook()
    sheet = workbook.active
    sheet.title = "Отчёт"

    header_font = Font(bold=True, color="FFFFFF")
    header_fill = PatternFill("solid", fgColor="305496")
    thin = Side(style="thin", color="BFBFBF")
    border = Border(left=thin, right=thin, top=thin, bottom=thin)
    status_fills = {
        STATUS_ONLINE: PatternFill("solid", fgColor="C6EFCE"),
        STATUS_DOWN: PatternFill("solid", fgColor="FFC7CE"),
        STATUS_UNKNOWN: PatternFill("solid", fgColor="EDEDED"),
    }

    # Шапка отчёта: что это и когда сформировано.
    generated = generated_at or dt.datetime.now()
    sheet.append([TITLE])
    sheet.merge_cells(start_row=1, start_column=1, end_row=1, end_column=len(COLUMNS))
    sheet.cell(1, 1).font = Font(bold=True, size=14)
    sheet.cell(1, 1).alignment = Alignment(horizontal="left", vertical="center")

    subtitle = f"Сформирован: {generated:%d.%m.%Y %H:%M:%S}"
    if period:
        subtitle = f"Период: {period}. " + subtitle
    sheet.append([subtitle])
    sheet.merge_cells(start_row=2, start_column=1, end_row=2, end_column=len(COLUMNS))
    sheet.cell(2, 1).font = Font(italic=True, color="666666")
    sheet.cell(2, 1).alignment = Alignment(horizontal="left", vertical="center")

    sheet.append([])  # пустая строка между шапкой и таблицей
    sheet.append(list(COLUMNS))
    header_row = sheet.max_row

    for cell in sheet[header_row]:
        cell.font = header_font
        cell.fill = header_fill
        cell.alignment = Alignment(horizontal="center", vertical="center")
        cell.border = border

    for row in rows:
        sheet.append(
            [
                row.number,
                row.date,
                row.group or None,
                row.network or None,
                row.name,
                row.address or None,
                row.status or None,
                row.first_up.time() if row.first_up else None,
                row.last_down.time() if row.last_down else None,
            ]
        )
        row_index = sheet.max_row
        sheet.cell(row_index, 2).number_format = "DD.MM.YYYY"
        sheet.cell(row_index, 8).number_format = "HH:MM:SS"
        sheet.cell(row_index, 9).number_format = "HH:MM:SS"
        for column in range(1, len(COLUMNS) + 1):
            cell = sheet.cell(row_index, column)
            cell.border = border
            if column == 1:
                cell.alignment = Alignment(horizontal="center")
        status_cell = sheet.cell(row_index, 7)
        if row.status in status_fills:
            status_cell.fill = status_fills[row.status]

    for index, width in enumerate((6, 12, 10, 18, 26, 16, 16, 20, 22), 1):
        sheet.column_dimensions[get_column_letter(index)].width = width
    sheet.freeze_panes = f"A{header_row + 1}"
    sheet.auto_filter.ref = (
        f"A{header_row}:{get_column_letter(len(COLUMNS))}{max(header_row, sheet.max_row)}"
    )

    workbook.save(target)
    return target
