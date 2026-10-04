"""Завдання 3: Хешування, CSV та JSON логування (Варіант 4)."""

import csv
from datetime import datetime, timezone
import hashlib
import json
import os


class ValidationError(Exception):
    """Кастомний виняток для валідації паролів."""


def log_event(func):
    """Декоратор для логування подій у JSON."""

    def wrapper(*args, **kwargs):
        result, status = func(*args, **kwargs)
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
    if not password or not salt:
        raise ValueError("Пароль та сіль не можуть бути порожніми")

    if len(password) < 14:  # Варіант 4: min_length = 14
        raise ValidationError("Пароль занадто короткий (мін. 14 символів)")

    salted_password = password + salt
    return hashlib.sha512(salted_password.encode("utf-8")).hexdigest()


@log_event
def login(username: str, password_hash: str, db_file: str) -> tuple[bool, str]:
    """Автентифікація користувача за хешем з CSV."""
    if not os.path.exists(db_file):
        return False, "Database file not found"

    try:
        with open(db_file, "r", encoding="utf-8") as f:
            reader = csv.reader(f)
            next(reader, None)  # Пропускаємо рядок заголовків (login, hash)
            for row in reader:
                if len(row) == 2 and row[0] == username:
                    if row[1] == password_hash:
                        return True, "success"
                    return False, "wrong_password"
    except OSError:
        return False, "file_read_error"

    return False, "user_not_found"


def run_task3() -> None:
    """Основна функція виконання Завдання 3."""
    print("\n" + "=" * 50)
    print("ЗАВДАННЯ 3: Хешування та логування")
    print("=" * 50)

    # Список тестових користувачів з паролями (>= 14 символів за Варіантом 4)
    test_users = [
        ("admin", "AdminSuperPassword2023!"),
        ("user1", "SuperSecurePassword2023!"),
        ("user2", "Short123"),  # Викличе ValidationError (< 14 символів)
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

    registered_hashes = {}
    with open(db_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        # Записуємо заголовок login,hash як у прикладі
        writer.writerow(["login", "hash"])

        for u, p in test_users:
            try:
                h = generate_hash(p)
                writer.writerow([u, h])
                registered_hashes[u] = h
                print(f"[УСПІХ] Зареєстровано {u}")
            except (ValidationError, ValueError) as e:
                print(f"[ПОМИЛКА] {u}: {e}")

    print("\nТест автентифікації:")
    if "admin" in registered_hashes:
        login("admin", registered_hashes["admin"], db_path)
        login("admin", "wrong_hash_example", db_path)


if __name__ == "__main__":
    run_task3()