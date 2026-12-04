#!/usr/bin/env python3
"""Добавляет правило маршрутизации DNS через VPN во все конфигурации.

Проблема: DNS-запросы (8.8.8.8, 1.1.1.1) пытаются идти напрямую, но провайдер
их блокирует. Поэтому пинг к VPN-серверу есть, но сайты не открываются.

Решение: добавить правило для порта 53 (DNS) в начало routing.rules,
чтобы DNS-запросы шли через VPN.
"""

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent
CONFIG_DIR = ROOT / "configs"


def has_dns_rule(rules):
    """Проверяет, есть ли уже правило для DNS (порт 53)."""
    for rule in rules:
        if rule.get("port") == "53" or rule.get("port") == 53:
            return True
    return False


def find_balancer_or_proxy_tag(rules):
    """Находит balancerTag или outboundTag из существующих правил.

    Возвращает tuple: (тип, значение) где тип = 'balancer' или 'outbound'
    """
    # Ищем первое правило с balancerTag (кроме specific domains)
    for rule in rules:
        if "balancerTag" in rule and rule.get("type") == "field":
            # Пропускаем правила для конкретных доменов
            if "domain" not in rule or rule.get("domain") == ["domain:2ip.ru"]:
                return ("balancer", rule["balancerTag"])

    # Если балансировщика нет, ищем proxy outbound
    for rule in rules:
        tag = rule.get("outboundTag")
        if tag and tag not in ("direct", "block"):
            return ("outbound", tag)

    # Если ничего не нашли, используем значение по умолчанию
    return ("outbound", "proxy")


def fix_dns_routing(config_path):
    """Добавляет правило DNS в конфигурацию, если его нет."""
    try:
        data = json.loads(config_path.read_text(encoding="utf-8-sig"))
    except json.JSONDecodeError as e:
        print(f"[X] {config_path.name}: битый JSON - {e}")
        return False

    routing = data.get("routing")
    if not routing:
        print(f"[!] {config_path.name}: нет секции routing")
        return False

    rules = routing.get("rules", [])
    if has_dns_rule(rules):
        print(f"[OK] {config_path.name}: правило DNS уже есть")
        return False

    # Определяем тип правила
    rule_type, tag_value = find_balancer_or_proxy_tag(rules)

    # Создаем новое правило для DNS
    if rule_type == "balancer":
        dns_rule = {
            "port": "53",
            "network": "udp",
            "balancerTag": tag_value,
            "type": "field"
        }
    else:
        dns_rule = {
            "port": "53",
            "network": "udp",
            "outboundTag": tag_value,
            "type": "field"
        }

    # Добавляем правило в начало списка
    rules.insert(0, dns_rule)
    routing["rules"] = rules

    # Сохраняем
    config_path.write_text(
        json.dumps(data, ensure_ascii=False, indent=4),
        encoding="utf-8",
        newline="\n"
    )

    tag_type = "balancer" if rule_type == "balancer" else "outbound"
    print(f"[+] {config_path.name}: DNS -> {tag_value} ({tag_type})")
    return True


def main():
    if not CONFIG_DIR.is_dir():
        print(f"[X] Папка {CONFIG_DIR} не найдена")
        return

    config_files = sorted(CONFIG_DIR.rglob("*.json"))
    if not config_files:
        print(f"[X] В {CONFIG_DIR} нет .json файлов")
        return

    print(f"Найдено конфигураций: {len(config_files)}\n")

    fixed_count = 0
    for path in config_files:
        if fix_dns_routing(path):
            fixed_count += 1

    print(f"\n{'='*60}")
    print(f"Исправлено: {fixed_count} из {len(config_files)}")

    if fixed_count > 0:
        print("\n[OK] Теперь запустите:")
        print("     python generate_subscription.py")


if __name__ == "__main__":
    main()
