# багаторівнева система контролю доступу
def check_access(
    user_info: dict, resource_level: int, blocked_users: set
) -> tuple[bool, str]:
    """Перевіряє доступ користувача до ресурсу."""
    if not user_info:
        return False, "User not found"

    username = user_info.get("username")
    if username in blocked_users:
        return False, "User is blocked"

    if not user_info.get("active", False):
        return False, "Account inactive"

    if user_info.get("clearance", 0) >= resource_level:
        return True, "Access granted"

    return False, "Insufficient clearance"


def run_task2() -> None:
    """Основна функція виконання Завдання 2."""
    users = {
        "ciso_office": {
            "username": "ciso_office",
            "role": "ciso",
            "clearance": 4,
            "department": "Executive",
            "active": True,
        },
        "threat_hunter": {
            "username": "threat_hunter",
            "role": "threat_analyst",
            "clearance": 3,
            "department": "Threat Intel",
            "active": True,
        },
        "junior_dev": {
            "username": "junior_dev",
            "role": "junior_developer",
            "clearance": 2,
            "department": "Development",
            "active": True,
        },
        "visitor_acc": {
            "username": "visitor_acc",
            "role": "visitor",
            "clearance": 1,
            "department": "Guest",
            "active": True,
        },
        "legacy_sys": {
            "username": "legacy_sys",
            "role": "legacy",
            "clearance": 2,
            "department": "Legacy",
            "active": False,
        },
    }

    resources = [
        ("threat_intelligence", 4),
        ("malware_samples", 3),
        ("coding_guidelines", 2),
        ("visitor_wifi", 1),
        ("strategic_plans", 4),
        ("demo_environment", 1),
        ("risk_assessments", 3),
        ("crypto_keys", 4),
        ("api_documentation", 2),
        ("guest_portal", 1),
    ]

    security_levels = ("Guest", "Employee", "Privileged", "Executive")
    blocked_users = {"legacy_sys", "malicious_user", "expired_guest"}

    print("ЗАВДАННЯ 2: Система контролю доступу")

    print("Рівні безпеки ресурсів:")
    for name, level in resources:
        text_level = security_levels[level - 1]
        print(f" - {name}: {text_level} (Level {level})")

    print("\nРезультати перевірки доступу:")
    for user_key in list(users.keys()) + ["malicious_user", "unknown_user"]:
        u_info = users.get(user_key)
        if not u_info and user_key in blocked_users:
            u_info = {"username": user_key, "active": True}

        for res_name, res_level in resources[:4]:  # Демонстрація перевірки
            allowed, reason = check_access(u_info, res_level, blocked_users)
            status = "ALLOW" if allowed else f"DENY ({reason})"
            print(f"user=[{user_key}] resource=[{res_name}] -> {status}")


if __name__ == "__main__":
    run_task2()
