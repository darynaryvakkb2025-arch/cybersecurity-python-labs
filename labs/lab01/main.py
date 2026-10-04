import sys
from pathlib import Path

sys.path.append(str(Path(__file__).resolve().parents[2]))

from labs.lab01.task1 import run_task1
from labs.lab01.task2 import run_task2
from labs.lab01.task3 import run_task3
from shared.student import GROUP_NAME, STUDENT_NAME, VARIANT_NUMBER


def main():
    print("=" * 60)
    print("ЛАБОРАТОРНА РОБОТА №1")
    print(f"Студент: {STUDENT_NAME}")
    print(f"Група:   {GROUP_NAME}")
    print(f"Варіант: {VARIANT_NUMBER}")
    print("=" * 60)

    run_task1()
    run_task2()
    run_task3()


if __name__ == "__main__":
    main()