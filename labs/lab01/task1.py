"""Завдання 1: Аналізатор надійності паролів (Варіант 4)."""


def validate_password(password: str, criteria: dict, forbidden: set) -> str:
    """Визначає рівень надійності пароля за заданими критеріями."""
    if password in forbidden or len(password) < criteria.get("min_length", 7):
        return "Заборонений"

    has_digit = any(c.isdigit() for c in password)
    has_upper = any(c.isupper() for c in password)
    has_spec = any(not c.isalnum() for c in password)

    digits_ok = not criteria.get("require_digits", True) or has_digit
    upper_ok = not criteria.get("require_upper", True) or has_upper
    special_ok = not criteria.get("require_special", True) or has_spec

    all_criteria = digits_ok and upper_ok and special_ok

    if all_criteria and len(password) >= criteria.get("min_length", 7) + 4:
        return "Дуже сильний"
    if all_criteria:
        return "Сильний"
    if has_digit or has_upper or has_spec:
        return "Слабкий"

    return "Середній"


def run_task1() -> None:
    """Основна функція виконання Завдання 1."""
    passwords = [
        "Security@2023",
        "pass",
        "MyStr0ng#Key",
        "root",
        "Advanc3d@Pass",
        "user",
        "Protec7!Pass",
        "1234",
        "Elite@Secur1ty",
        "admin123",
    ]

    criteria = {
        "min_length": 7,
        "require_digits": True,
        "require_upper": True,
        "require_special": True,
    }

    forbidden_passwords = {
        "pass",
        "root",
        "user",
        "1234",
        "admin123",
        "password",
    }

    print("\n" + "=" * 50)
    print("ЗАВДАННЯ 1: Аналіз надійності паролів")
    print("=" * 50)
    print(f"{'Пароль':<20} | {'Статус':<15}")
    print("-" * 38)

    for pwd in passwords:
        status = validate_password(pwd, criteria, forbidden_passwords)
        print(f"{pwd:<20} | {status:<15}")


if __name__ == "__main__":
    run_task1()