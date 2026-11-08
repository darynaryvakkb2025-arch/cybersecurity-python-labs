import json
import logging
import sqlite3
from contextlib import closing

logger = logging.getLogger(__name__)

from labs.lab03.database import DATABASE_PATH, get_connection, initialize_database

SEED_PATH = DATABASE_PATH.parent / "seed.json"


def seed_database() -> None:
    """Заповнити базу початковими даними з JSON в одній транзакції."""
    initialize_database()

    if not SEED_PATH.exists():
        logger.error("Файл seed.json не знайдено.")
        return

    with open(SEED_PATH, "r", encoding="utf-8") as f:
        data = json.load(f)

    with closing(get_connection()) as connection:
        cursor = connection.cursor()

        # Перевірка, чи база вже не порожня
        cursor.execute("SELECT COUNT(*) FROM categories")
        if cursor.fetchone()[0] > 0:
            print("База даних вже містить дані. Пропускаємо заповнення.")
            return

        try:
            with connection:
                for cat in data.get("categories", []):
                    connection.execute(
                        "INSERT INTO categories (id, name) VALUES (?, ?)",
                        (cat["id"], cat["name"]),
                    )

                for rec in data.get("records", []):
                    connection.execute(
                        """INSERT INTO records (code, title, category_id, value, status)
                           VALUES (?, ?, ?, ?, ?)""",
                        (
                            rec["code"],
                            rec["title"],
                            rec["category_id"],
                            rec["value"],
                            rec["status"],
                        ),
                    )
            print("База успішно заповнена початковими даними.")
        except sqlite3.IntegrityError as e:
            print(f"Помилка цілісності даних при заповненні seed: {e}")
        except sqlite3.Error as e:
            print(f"Помилка бази даних: {e}")


if __name__ == "__main__":
    seed_database()
