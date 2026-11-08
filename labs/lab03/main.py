from contextlib import asynccontextmanager

from fastapi import FastAPI

from labs.lab03.config import DOMAIN_NAME, THRESHOLD, UNIT, VARIANT_NUMBER
from labs.lab03.database import initialize_database
from labs.lab03.routers import categories, records
from shared import student


@asynccontextmanager
async def lifespan(app: FastAPI):
    # Ініціалізація БД при запуску сервісу
    initialize_database()
    yield


app = FastAPI(
    title=f"Variant {VARIANT_NUMBER}: {DOMAIN_NAME}",
    description=f"Сервіс обліку подій автентифікації. Одиниця вимірювання: {UNIT}. Поріг: {THRESHOLD}.",
    lifespan=lifespan,
)

app.include_router(categories.router)
app.include_router(records.router)


@app.get("/ping")
def ping():
    return {"status": "ok"}


@app.get("/student")
def get_student():
    return {
        "student_name": student.STUDENT_NAME,
        "group_name": student.GROUP_NAME,
        "variant_number": student.VARIANT_NUMBER,
    }
