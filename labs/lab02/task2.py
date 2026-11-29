import json
import logging
import re
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path

# Налаштування логування
logging.basicConfig(
    level=logging.INFO, format="[%(levelname)s] %(message)s", force=True
)


class SSHLogAnalyzer:
    def __init__(self, auth_log_path: str, threshold: int = 5, window_min: int = 5):
        self.auth_log_path = Path(auth_log_path)
        self.threshold = threshold
        self.window_min = window_min
        self.bruteforce_ips = {}
        self.time_range_str = "Невідомо"

    def parse_log(self):
        if not self.auth_log_path.exists():
            print(f"[ERROR] Файл логу не знайдено за шляхом: {self.auth_log_path}")
            return False

        print(f"[INFO] Аналізуємо події аутентифікації в {self.auth_log_path}...")

        # Регулярний вираз для пошуку Failed та Accepted паролів
        log_pattern = re.compile(
            r"^(?P<month>[A-Z][a-z]{2}\s+\d+\s+\d{2}:\d{2}:\d{2})\s+"
            r"(?P<host>[\w-]+)\s+"
            r"(?P<process>[\w\[\]-]+):\s+"
            r"(?P<status>Failed|Accepted)\s+password\s+"
            r"(?:invalid user\s+)?(?P<user>[\w-]+)\s+from\s+"
            r"(?P<ip>\d{1,3}(?:\.\d{1,3}){3})"
        )

        attempts_by_ip = defaultdict(list)
        line_count = 0
        timestamps = []

        with open(self.auth_log_path, "r", encoding="utf-8") as f:
            for line in f:
                line_count += 1
                match = log_pattern.match(line.strip())
                if match:
                    data = match.groupdict()
                    time_str = data["month"]
                    current_year = datetime.now(timezone.utc).year
                    dt_str = f"{current_year} {time_str}"

                    try:
                        event_time = datetime.strptime(
                            dt_str, "%Y %b %d %H:%M:%S"
                        ).replace(tzinfo=timezone.utc)
                    except ValueError:
                        continue

                    timestamps.append(event_time)
                    ip = data["ip"]
                    username = data["user"]
                    status = data["status"]

                    # Зберігаємо лише невдалі спроби
                    if status == "Failed":
                        attempts_by_ip[ip].append(
                            {"time": event_time, "user": username}
                        )

        if timestamps:
            min_t = min(timestamps).strftime("%Y-%m-%d %H:%M:%S")
            max_t = max(timestamps).strftime("%Y-%m-%d %H:%M:%S")
            self.time_range_str = f"{min_t} до {max_t}"

        print(
            f"[INFO] Оброблено {line_count} рядків (Часовий діапазон: {self.time_range_str})"
        )

        # Пошук брутфорсу
        for ip, attempts in attempts_by_ip.items():
            attempts.sort(key=lambda x: x["time"])

            for i in range(len(attempts)):
                start_time = attempts[i]["time"]
                window_end_timestamp = start_time.timestamp() + (self.window_min * 60)

                fail_count = 0
                users_list = []

                for j in range(i, len(attempts)):
                    if attempts[j]["time"].timestamp() <= window_end_timestamp:
                        fail_count += 1
                        username = attempts[j]["user"]
                        if username not in users_list:
                            users_list.append(username)
                    else:
                        break

                if fail_count >= self.threshold:
                    self.bruteforce_ips[ip] = {
                        "total_fails": fail_count,
                        "target_users": users_list,
                    }
                    print(
                        f"[ERROR] Брутфорс виявлено! IP: {ip} | Всього невдалих спроб: {fail_count} | Цільові користувачі: {', '.join(users_list)}"
                    )
                    break

        return True

    def print_results(self):
        print("\nРезультати виявлення SSH Bruteforce")
        print(
            f"Поріг невдалих спроб: >{self.threshold} спроб за {self.window_min} хвилин\n"
        )

        if self.bruteforce_ips:
            for ip, info in self.bruteforce_ips.items():
                users_str = ", ".join(info["target_users"])
                print(
                    f"[ALERT] Bruteforce Detected! IP: {ip} | Total Failures: {info['total_fails']} | Target Users: {users_str}"
                )
        else:
            print("Підозрілих атак методом брутфорсу не виявлено.")

        print("\nРекомендований чорний список (IP-адреси для блокування)")
        for ip in list(self.bruteforce_ips.keys()):
            print(ip)

    def export_blocklist(self, output_path: str):  # експорт чорного списку у JSON
        output_file = Path(output_path)
        output_file.parent.mkdir(parents=True, exist_ok=True)

        report_data = {  # формуємо дані для JSON-звіту
            "analysis_time": datetime.now(timezone.utc).strftime(
                "%Y-%m-%d %H:%M:%S UTC"
            ),
            "threshold": self.threshold,
            "window_minutes": self.window_min,
            "blocked_ips": list(self.bruteforce_ips.keys()),
        }

        with open(output_file, "w", encoding="utf-8") as f:
            json.dump(
                report_data, f, indent=4, ensure_ascii=False
            )  # Зберігаємо дані у JSON-файл

        print(f"[INFO] Чорний список успішно експортовано до {output_path}")


def run_task2_analysis(args):
    analyzer = SSHLogAnalyzer(
        auth_log_path=args.auth_log,
        threshold=args.threshold,
        window_min=args.window_min,
    )
    success = analyzer.parse_log()
    if success:
        analyzer.print_results()
        if args.output_json:
            analyzer.export_blocklist(args.output_json)
