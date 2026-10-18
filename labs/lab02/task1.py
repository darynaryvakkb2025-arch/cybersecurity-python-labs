import hashlib
import hmac
import os

re = __import__("re")
from dataclasses import dataclass
from datetime import datetime, timezone

# Константи
ITERATIONS = 100000
SESSION_TIMEOUT_SEC = 900


class User:
    def __init__(self, username, email, role="user", active=True, password=None):
        self.username = username
        self.email = email  # Викличе сеттер з валідацією
        self.role = role
        self.active = active

        if password:
            self.set_password(password)
        else:
            self.__password_hash = b""
            self.__password_salt = b""

    @property
    def email(self):
        return self.__email

    @email.setter
    def email(self, value):
        # Проста перевірка формату email через регулярний вираз
        pattern = r"^[a-zA-Z][a-zA-Z0-9_. -]{2,63}@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$"
        if not re.match(pattern, value):
            raise ValueError(f"Неправильний формат email: {value}")
        self.__email = value

    def set_password(self, password):
        # Генеруємо випадкову сіль та хешуємо пароль
        self.__password_salt = os.urandom(16)
        self.__password_hash = hashlib.pbkdf2_hmac(
            "sha256", password.encode("utf-8"), self.__password_salt, ITERATIONS
        )

    def check_password(self, password):
        if not self.__password_hash or not self.__password_salt:
            return False
        test_hash = hashlib.pbkdf2_hmac(
            "sha256", password.encode("utf-8"), self.__password_salt, ITERATIONS
        )
        return hmac.compare_digest(test_hash, self.__password_hash)

    def deactivate(self):
        self.active = False

    def __str__(self):
        return f"User(username={self.username}, email={self.email}, role={self.role}, active={self.active})"


class Admin(User):
    def __init__(self, username, email, password=None, permissions=None):
        super().__init__(username, email, role="admin", active=True, password=password)
        # Використовуємо множину для прав, уникаючи змінюваних аргументів за замовчуванням
        if permissions is None:
            self.permissions = set()
        else:
            self.permissions = set(permissions)

    def grant_permission(self, permission):
        self.permissions.add(permission)

    def revoke_permission(self, permission):
        if permission in self.permissions:
            self.permissions.remove(permission)

    def has_permission(self, permission):
        return permission in self.permissions

    def __str__(self):
        perms_str = ", ".join(self.permissions) if self.permissions else "немає"
        return f"Admin(username={self.username}, email={self.email}, permissions=[{perms_str}])"


class Session:
    def __init__(self, ip):
        self.ip = ip
        self.login_time = datetime.now(timezone.utc)
        self.last_activity = self.login_time

    def touch(self):
        self.last_activity = datetime.now(timezone.utc)

    def is_active(self, timeout_sec):
        if timeout_sec <= 0:
            raise ValueError("Таймаут має бути додатним числом")
        now = datetime.now(timezone.utc)
        diff = (now - self.last_activity).total_seconds()
        return diff <= timeout_sec


@dataclass
class LogRecord:
    timestamp: datetime
    username: str
    action: str


class AuditLog:
    def __init__(self):
        self.records = []

    def add_log(self, username, action):
        record = LogRecord(
            timestamp=datetime.now(timezone.utc), username=username, action=action
        )
        self.records.append(record)

    def show_all(self):
        for r in self.records:
            print(
                f"[{r.timestamp.strftime('%Y-%m-%d %H:%M:%S')} UTC] Користувач: {r.username} | Дія: {r.action}"
            )


class UserAccount:
    def __init__(self, user):
        self.user = user
        self.session = None
        self.audit = AuditLog()

    def login(self, username, password, ip):
        if not self.user.active:
            self.audit.add_log(username, "login_failure_inactive")
            print("Помилка: Обліковий запис деактивовано.")
            return False

        if self.user.username == username and self.user.check_password(password):
            self.session = Session(ip)
            self.audit.add_log(username, "login_success")
            print(f"Успішний вхід для користувача {username} з IP {ip}")
            return True
        else:
            self.audit.add_log(username, "login_failure")
            print("Помилка: Невірне ім'я користувача або пароль.")
            return False

    def is_authenticated(self):
        if self.session is None:
            return False
        if self.session.is_active(SESSION_TIMEOUT_SEC):
            # Якщо сесія активна, оновлюємо час останньої активності
            self.session.touch()
            return True
        else:
            # Час вийшов
            self.session = None
            return False

    def logout(self):
        if self.session:
            self.audit.add_log(self.user.username, "logout")
            self.session = None
            print("Вихід із системи виконано успішно.")
        else:
            print("Немає активної сесії.")

    def __getitem__(self, key):
        if key == "user":
            return self.user
        elif key == "session":
            return self.session
        elif key == "audit":
            return self.audit
        else:
            raise KeyError(f"Невідомий ключ: {key}")

    def __setitem__(self, key, value):
        if key == "user":
            if not isinstance(value, User):
                raise TypeError("Значення повинно бути об'єктом класу User")
            self.user = value
        elif key == "session":
            if value is not None and not isinstance(value, Session):
                raise TypeError("Значення повинно бути об'єктом класу Session")
            self.session = value
        else:
            raise KeyError(f"Доступ заборонено або невідомий ключ: {key}")


# Функція для демонстрації (викликається з main.py)
def run_task1_demo():
    print(" ДЕМОНСТРАЦІЯ ЗАВДАННЯ 1 ")

    # 1. Створюємо звичайного користувача
    u = User("ivan_ivanov", "ivan@gmail.com", "user", True, "Secret123!")
    print(u)

    # Перевірка валідації email (зміні на правильний/неправильний)
    try:
        u.email = "bad-email"
    except ValueError as e:
        print(f"Зловили очікувану помилку email: {e}")

    u.email = "ivan.new@gmail.com"
    print(f"Змінений email: {u.email}")

    # 2. Створюємо профіль і тестуємо вхід
    account = UserAccount(u)
    account.login("ivan_ivanov", "Secret123!", "192.168.1.50")

    print(f"Чи автентифікований? {account.is_authenticated()}")

    # 3. Створюємо Адміна (наслідування)
    admin = Admin("admin_boss", "boss@corp.ua", "AdminPass99!", {"read", "write"})
    print(admin)
    admin.grant_permission("delete")
    print(f"Права після додавання: {admin.permissions}")

    # 4. Перевірка логування та виходу
    account.logout()
    print("--- Журнал аудиту ---")
    account.audit.show_all()
