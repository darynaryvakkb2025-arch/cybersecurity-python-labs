# Лабораторна робота №4: Інтеграція із зовнішніми Web API та автоматизоване тестування

- **Виконала:** Ривак Дарина Орестівна
- **Варіант:** 4 (Відсутність потрібної взаємодії користувача: поріг `8.0`, поле `userInteraction`, очікуване значення `"NONE"`)

## Встановлення залежностей

pip install -r requirements.txt

## Запуск утиліти

Локальний режим (без доступу до мережі):

python -m labs.lab04.main --cve CVE-2099-10001 --input labs/lab04/data/nvd_sample.json

Запит до NVD API:

python -m labs.lab04.main --cve CVE-2021-44228

## Формат звіту

Утиліта виводить у stdout один JSON-об'єкт із полями: `cve_id`, `variant`, `description`, `vuln_status`, `cvss_version`, `score`, `score_source`, `vector`, `rule`, `observed`, `decision` (`not_found`, `rejected`, `insufficient_data`, `review`, `other`).

## Запуск тестів та перевірка стилю коду

python -m pytest labs/lab04/tests -q
ruff check labs/lab04
ruff format --check labs/lab04