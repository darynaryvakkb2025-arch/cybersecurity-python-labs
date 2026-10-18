import argparse
import sys
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent.parent
sys.path.append(str(ROOT_DIR))

from labs.lab02.task1 import run_task1_demo
from labs.lab02.task2 import run_task2_analysis
from shared.student import GROUP_NAME, STUDENT_NAME, VARIANT_NUMBER


def main():
    print(f"Студент: {STUDENT_NAME} | Група: {GROUP_NAME} | Варіант: {VARIANT_NUMBER}")

    parser = argparse.ArgumentParser(
        description="Консольна утиліта для задач кібербезпеки (Лабораторна робота №2)"
    )
    subparsers = parser.add_subparsers(
        dest="command", required=True, help="Доступні команди"
    )

    subparsers.add_parser(
        "demo", help="Запустити демонстрацію об'єктно-орієнтованої моделі (Завдання 1)"
    )

    analyze_parser = subparsers.add_parser(
        "analyze", help="Запустити аналізатор логів аутентифікації SSH (Завдання 2)"
    )

    # Абсолютний шлях прямо до твого файлу
    absolute_auth_path = r"C:\Users\User\OneDrive\Документи\NULP\Скриптові мови\cybersecurity-python-labs\labs\lab02\data\data_v04\auth.log"

    analyze_parser.add_argument(
        "--auth-log", default=absolute_auth_path, help="Шлях до файлу auth"
    )
    analyze_parser.add_argument(
        "--threshold", type=int, default=5, help="Поріг невдалих спроб входу"
    )
    analyze_parser.add_argument(
        "--window-min", type=int, default=5, help="Часове вікно в хвилинах"
    )
    analyze_parser.add_argument(
        "--output-json",
        default="labs/lab02/data/blocklist_ips.json",
        help="Шлях для збереження JSON-звіту",
    )

    args = parser.parse_args()

    if args.command == "demo":
        run_task1_demo()
    elif args.command == "analyze":
        run_task2_analysis(args)


if __name__ == "__main__":
    main()
