"""Завдання 3: Хешування, CSV та JSON логування (Варіант 4)."""

import csv
import hashlib
import json
import os
from datetime import datetime, timezone


class ValidationError(Exception):
    """Кастомний виняток для валідації паролів."""


def log_event(func):
    """Декоратор для логування подій у JSON."""

    def wrapper(*args, **kwargs):
        try:
            result, status = func(*args, **kwargs)
        except Exception as e:
            result, status = False, f"Exception: {e}"
            raise
        finally:
            log_entry = {
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "event": func.__name__,
                "args": [str(a) for a in args],
                "result": status,
            }

            os.makedirs("labs/lab01/data", exist_ok=True)
            log_file = "labs/lab01/data/log.json"

            logs = []
            if os.path.exists(log_file):
                try:
                    with open(log_file, "r", encoding="utf-8") as f:
                        logs = json.load(f)
                except (json.JSONDecodeError, OSError):
                    logs = []

            logs.append(log_entry)
            with open(log_file, "w", encoding="utf-8") as f:
                json.dump(logs, f, indent=4, ensure_ascii=False)

        return result, status

    return wrapper


def generate_hash(password: str, salt: str = "00004") -> str:
    """Генерує SHA-512 хеш із сіллю (Варіант 4)."""
    if not password:
        raise ValueError("Логін або пароль не можуть бути порожніми.")

    if len(password) < 14:  # Варіант 4: min_length = 14
        raise ValidationError(
            "Пароль занадто короткий. Мінімальна довжина: 14"
        )

    salted_password = password + salt
    return hashlib.sha512(salted_password.encode("utf-8")).hexdigest()


@log_event
def login(username: str, password: str, db_file: str) -> tuple[bool, str]:
    """Автентифікація користувача за паролем через CSV-базу."""
    if not username or not password:
        raise ValueError("Логін або пароль не можуть бути порожніми.")

    if not os.path.exists(db_file):
        return False, "Database file not found"

    try:
        pwd_hash = generate_hash(password)
    except (ValidationError, ValueError):
        pwd_hash = None

    try:
        with open(db_file, "r", encoding="utf-8") as f:
            reader = csv.reader(f)
            next(reader, None)  # Пропускаємо заголовок (login,hash)
            for row in reader:
                if len(row) == 2 and row[0] == username:
                    if pwd_hash and row[1] == pwd_hash:
                        return True, "success"
                    return False, "wrong_password"
    except OSError:
        return False, "file_read_error"

    return False, "user_not_found"


def run_task3() -> None:
    """Основна функція виконання Завдання 3."""
    print("=" * 65)
    print("Завдання 3 | Варіант 4")
    print("=" * 65)

    print("\n--- 1. Реєстрація користувачів (Створення бази) ---")

    test_users = [
        ("admin", "AdminSuperPassword2023!"),
        ("user1", "SuperSecurePassword2023!"),
        ("user2", "Short123"),  # Валідаційна помилка (< 14 символів)
        ("user3", "AnotherVeryLongPassword456#"),
        ("user4", "ComplexPasswordForUser4!"),
        ("user5", "User5SecurePassPhrase99"),
        ("user6", "User6CryptoSecureKey123"),
        ("user7", "User7StrongAndLongPass!"),
        ("user8", "User8PasswordRequirementCheck"),
        ("user9", "User9FinalPasswordTest2023"),
    ]

    os.makedirs("labs/lab01/data", exist_ok=True)
    db_path = "labs/lab01/data/users.csv"

    with open(db_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(["login", "hash"])

        for u, p in test_users:
            try:
                h = generate_hash(p)
                writer.writerow([u, h])
            except (ValidationError, ValueError) as e:
                print(f"[-] Помилка реєстрації {u}: {e}")

    print("[+] Користувачів оброблено та записано в users.csv")

    print("\n--- 2. Читання бази даних ---")
    print(f"{'Логін':<15} | {'Хеш (перші 40 символів)':<40}")
    print("-" * 60)

    if os.path.exists(db_path):
        with open(db_path, "r", encoding="utf-8") as f:
            reader = csv.reader(f)
            next(reader, None)  # Пропускаємо заголовок
            for row in reader:
                if len(row) == 2:
                    login_name, h_val = row[0], row[1]
                    print(f"{login_name:<15} | {h_val[:40]}...")

    print("\n--- 3. Тестування автентифікації та логування ---")

    # Правильний пароль
    res1, _ = login("admin", "AdminSuperPassword2023!", db_path)
    print(f"Вхід 'admin' (правильний пароль): {res1}")

    # Неправильний пароль
    res2, _ = login("user1", "WrongPassword12345!", db_path)
    print(f"Вхід 'user1' (неправильний пароль): {res2}")

    # Порожній пароль (Виняток)
    try:
        login("user4", "", db_path)
    except ValueError as e:
        print(f"Вхід 'user4' (порожній пароль): Спіймано виняток: {e}")

    print("\n[+] Усі тести завершено. Перевір файл log.json у папці data!\n")


if __name__ == "__main__":
    run_task3()