from contextlib import closing
from typing import Any

from labs.lab03.database import get_connection


def get_categories() -> list[dict[str, Any]]:
    with closing(get_connection()) as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT id, name FROM categories ORDER BY id ASC")
        rows = cursor.fetchall()
        return [{"id": r[0], "name": r[1]} for r in rows]


def create_category(name: str) -> dict[str, Any]:
    with closing(get_connection()) as conn:
        with conn:
            cursor = conn.cursor()
            cursor.execute("INSERT INTO categories (name) VALUES (?)", (name,))
            cat_id = cursor.lastrowid
        return {"id": cat_id, "name": name}


def delete_category(category_id: int) -> bool:
    with closing(get_connection()) as conn, conn:
        cursor = conn.cursor()
        cursor.execute("DELETE FROM categories WHERE id = ?", (category_id,))
        return cursor.rowcount > 0


def get_record_by_id(record_id: int) -> dict[str, Any] | None:
    with closing(get_connection()) as conn:
        cursor = conn.cursor()
        cursor.execute(
            """SELECT r.id, r.code, r.title, r.category_id, r.value, r.status, c.name
               FROM records r JOIN categories c ON r.category_id = c.id
               WHERE r.id = ?""",
            (record_id,),
        )
        row = cursor.fetchone()
        if not row:
            return None
        return {
            "id": row[0],
            "code": row[1],
            "title": row[2],
            "category_id": row[3],
            "value": row[4],
            "status": row[5],
            "category_name": row[6],
        }


def get_records(
    category_id: int | None = None,
    status: str | None = None,
    min_value: int | None = None,
    q: str | None = None,
    limit: int = 20,
    offset: int = 0,
) -> list[dict[str, Any]]:
    with closing(get_connection()) as conn:
        cursor = conn.cursor()
        query = """SELECT r.id, r.code, r.title, r.category_id, r.value, r.status, c.name
                   FROM records r JOIN categories c ON r.category_id = c.id WHERE 1=1"""
        params: list[Any] = []

        if category_id is not None:
            query += " AND r.category_id = ?"
            params.append(category_id)
        if status is not None:
            query += " AND r.status = ?"
            params.append(status)
        if min_value is not None:
            query += " AND r.value >= ?"
            params.append(min_value)
        if q is not None:
            query += " AND instr(r.title, ?) > 0"
            params.append(q)

        query += " ORDER BY r.id ASC LIMIT ? OFFSET ?"
        params.extend([limit, offset])

        cursor.execute(query, params)
        rows = cursor.fetchall()
        return [
            {
                "id": r[0],
                "code": r[1],
                "title": r[2],
                "category_id": r[3],
                "value": r[4],
                "status": r[5],
                "category_name": r[6],
            }
            for r in rows
        ]


def create_record(data: dict[str, Any]) -> dict[str, Any]:
    with closing(get_connection()) as conn, conn:
        cursor = conn.cursor()
        cursor.execute(
            """INSERT INTO records (code, title, category_id, value, status)
                   VALUES (?, ?, ?, ?, ?)""",
            (
                data["code"],
                data["title"],
                data["category_id"],
                data["value"],
                data["status"],
            ),
        )
        rec_id = cursor.lastrowid
    return get_record_by_id(rec_id)


def update_record(record_id: int, data: dict[str, Any]) -> dict[str, Any] | None:
    with closing(get_connection()) as conn, conn:
        cursor = conn.cursor()
        cursor.execute(
            """UPDATE records
                   SET code = ?, title = ?, category_id = ?, value = ?, status = ?
                   WHERE id = ?""",
            (
                data["code"],
                data["title"],
                data["category_id"],
                data["value"],
                data["status"],
                record_id,
            ),
        )
        if cursor.rowcount == 0:
            return None
    return get_record_by_id(record_id)


def delete_record(record_id: int) -> bool:
    with closing(get_connection()) as conn, conn:
        cursor = conn.cursor()
        cursor.execute("DELETE FROM records WHERE id = ?", (record_id,))
        return cursor.rowcount > 0


def create_records_bulk(records_data: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Атомарне вставлення списку записів."""
    created_ids = []
    with (
        closing(get_connection()) as conn,
        conn,
    ):  # Починає транзакцію, за винятку робить rollback
        cursor = conn.cursor()
        for item in records_data:
            cursor.execute(
                """INSERT INTO records (code, title, category_id, value, status)
                       VALUES (?, ?, ?, ?, ?)""",
                (
                    item["code"],
                    item["title"],
                    item["category_id"],
                    item["value"],
                    item["status"],
                ),
            )
            created_ids.append(cursor.lastrowid)

    res = []
    for r_id in created_ids:
        rec = get_record_by_id(r_id)
        if rec:
            res.append(rec)
    return res
