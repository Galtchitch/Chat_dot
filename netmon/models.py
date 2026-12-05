"""Модели предметной области."""

from __future__ import annotations

from dataclasses import dataclass

#: Поддерживаемые типы проверок.
KINDS = ("icmp", "tcp", "http")

#: Категории проверяемых ресурсов: обычные ПК и сайты.
GROUPS = ("pc", "site")

GROUP_TITLES = {"pc": "ПК", "site": "Сайты"}
GROUP_ONE = {"pc": "ПК", "site": "Сайт"}

_GROUP_ALIASES = {
    "pc": "pc",
    "пк": "pc",
    "компьютер": "pc",
    "компьютеры": "pc",
    "computer": "pc",
    "site": "site",
    "сайт": "site",
    "сайты": "site",
    "sites": "site",
    "web": "site",
    "веб": "site",
}


def parse_group(value: str) -> str | None:
    """Разобрать название категории: ``пк``/``сайт`` и их синонимы."""
    return _GROUP_ALIASES.get((value or "").strip().lower())


def group_title(group: str, plural: bool = True) -> str:
    """Название категории для сообщений: «ПК»/«Сайты»."""
    table = GROUP_TITLES if plural else GROUP_ONE
    return table.get(group or "pc", table["pc"])


@dataclass
class Host:
    """Один проверяемый узел сети."""

    name: str
    address: str
    kind: str = "icmp"
    port: int | None = None
    interval: int | None = None
    timeout: float | None = None
    enabled: bool = True
    #: Имя сети из config.yaml (может быть пустым).
    network: str = ""
    #: Категория ресурса: ``pc`` или ``site``.
    group: str = "pc"

    # Последнее известное состояние. Хранится в БД, чтобы после перезапуска
    # бот не рассылал оповещения заново и продолжал напоминания.
    ok: bool | None = None
    consecutive_failures: int = 0
    changed_at: float | None = None
    last_notified: float | None = None
    #: Когда узел проверяли последний раз (любой результат).
    checked_at: float | None = None
    latency: float | None = None
    detail: str = ""

    @property
    def target(self) -> str:
        """Человекочитаемая цель проверки, например ``nas:445``."""
        if self.port and self.kind in ("tcp", "http"):
            return f"{self.address}:{self.port}"
        return self.address
