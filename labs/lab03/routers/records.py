import sqlite3

from fastapi import APIRouter, HTTPException, Path, Query, status

from labs.lab03 import repository
from labs.lab03.schemas import RecordCreate, RecordRead, RecordReplace

router = APIRouter(prefix="/records", tags=["Records"])


@router.get("", response_model=list[RecordRead])
def get_records(
    category_id: int | None = Query(None, gt=0),
    status_filter: str | None = Query(None, alias="status"),
    min_value: int | None = Query(None, ge=0),
    q: str | None = Query(None, min_length=1, max_length=120),
    limit: int = Query(20, ge=1, le=100),
    offset: int = Query(0, ge=0),
):
    if category_id is not None:
        cats = repository.get_categories()
        if not any(c["id"] == category_id for c in cats):
            return []
    return repository.get_records(
        category_id=category_id,
        status=status_filter,
        min_value=min_value,
        q=q,
        limit=limit,
        offset=offset,
    )


@router.get("/{record_id}", response_model=RecordRead)
def get_record(record_id: int = Path(..., gt=0)):
    rec = repository.get_record_by_id(record_id)
    if not rec:
        raise HTTPException(status_code=404, detail="Запис не знайдено")
    return rec


@router.post("", response_model=RecordRead, status_code=status.HTTP_201_CREATED)
def create_record(rec: RecordCreate):
    try:
        result = repository.create_record(rec.model_dump())
        if not result:
            raise HTTPException(status_code=404, detail="Категорію не знайдено")
        return result
    except sqlite3.IntegrityError as e:
        err_msg = str(e)
        if "FOREIGN KEY" in err_msg.upper():
            raise HTTPException(status_code=404, detail="Вказану категорію не знайдено")
        raise HTTPException(status_code=409, detail="Дублікат унікального коду")


@router.put("/{record_id}", response_model=RecordRead)
def update_record(rec: RecordReplace, record_id: int = Path(..., gt=0)):
    if not repository.get_record_by_id(record_id):
        raise HTTPException(status_code=404, detail="Запис не знайдено")
    try:
        updated = repository.update_record(record_id, rec.model_dump())
        if not updated:
            raise HTTPException(status_code=404, detail="Категорію не знайдено")
        return updated
    except sqlite3.IntegrityError as e:
        err_msg = str(e)
        if "FOREIGN KEY" in err_msg.upper():
            raise HTTPException(status_code=404, detail="Вказану категорію не знайдено")
        raise HTTPException(status_code=409, detail="Дублікат унікального коду")


@router.delete("/{record_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_record(record_id: int = Path(..., gt=0)):
    success = repository.delete_record(record_id)
    if not success:
        raise HTTPException(status_code=404, detail="Запис не знайдено")


@router.post(
    "/bulk", response_model=list[RecordRead], status_code=status.HTTP_201_CREATED
)
def create_records_bulk(records: list[RecordCreate]):
    if not (1 <= len(records) <= 100):
        raise HTTPException(
            status_code=422, detail="Пакет повинен містити від 1 до 100 елементів"
        )

    # Перевірка дублікатів всередині самого пакета
    codes = [r.code for r in records]
    if len(codes) != len(set(codes)):
        raise HTTPException(status_code=409, detail="Дублікат коду всередині пакета")

    items = [r.model_dump() for r in records]
    try:
        return repository.create_records_bulk(items)
    except sqlite3.IntegrityError as e:
        err_msg = str(e)
        if "FOREIGN KEY" in err_msg.upper():
            raise HTTPException(status_code=404, detail="Вказану категорію не знайдено")
        raise HTTPException(status_code=409, detail="Дублікат коду в базі даних")
