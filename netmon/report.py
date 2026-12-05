"""Отчёт «включения и выключения узлов» в формате Excel (.xlsx)."""

from __future__ import annotations

import datetime as dt
from pathlib import Path
from typing import Any, BinaryIO, List, Optional, Tuple

from .storage import Storage

COLUMNS = ("№", "Дата", "Имя компьютера", "Первое включение", "Последнее выключение")

#: Строка отчёта: номер, дата, узел, первое включение, последнее выключение.
Row = Tuple[int, dt.date, str, Optional[dt.datetime], Optional[dt.datetime]]


def report_rows(
    storage: Storage,
    start: dt.date,
    end: dt.date,
    tz: dt.tzinfo | None = None,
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

    names = {host.name for host in storage.list_hosts()}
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
            rows.append(
                (
                    len(rows) + 1,
                    day,
                    name,
                    first_up.get((day, name)),
                    last_down.get((day, name)),
                )
            )
        day += dt.timedelta(days=1)
    return rows


def has_activity(rows: List[Row]) -> bool:
    """Есть ли в отчёте хотя бы один зафиксированный переход."""
    return any(row[3] or row[4] for row in rows)


def period_label(start: dt.date, end: dt.date) -> str:
    if start == end:
        return start.strftime("%d.%m.%Y")
    return f"{start.strftime('%d.%m.%Y')}–{end.strftime('%d.%m.%Y')}"


def file_name(start: dt.date, end: dt.date) -> str:
    if start == end:
        return f"netmon-{start:%Y-%m-%d}.xlsx"
    return f"netmon-{start:%Y-%m-%d}_{end:%Y-%m-%d}.xlsx"


def write_xlsx(rows: List[Row], target: str | Path | BinaryIO) -> Any:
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

    sheet.append(list(COLUMNS))
    for cell in sheet[1]:
        cell.font = header_font
        cell.fill = header_fill
        cell.alignment = Alignment(horizontal="center", vertical="center")
        cell.border = border

    for number, date, name, first_up, last_down in rows:
        sheet.append(
            [
                number,
                date,
                name,
                first_up.time() if first_up else None,
                last_down.time() if last_down else None,
            ]
        )
        row_index = sheet.max_row
        sheet.cell(row_index, 2).number_format = "DD.MM.YYYY"
        sheet.cell(row_index, 4).number_format = "HH:MM:SS"
        sheet.cell(row_index, 5).number_format = "HH:MM:SS"
        for column in range(1, len(COLUMNS) + 1):
            cell = sheet.cell(row_index, column)
            cell.border = border
            if column == 1:
                cell.alignment = Alignment(horizontal="center")

    for index, width in enumerate((6, 12, 28, 20, 22), 1):
        sheet.column_dimensions[get_column_letter(index)].width = width
    sheet.freeze_panes = "A2"
    sheet.auto_filter.ref = f"A1:{get_column_letter(len(COLUMNS))}{max(1, sheet.max_row)}"

    workbook.save(target)
    return target
