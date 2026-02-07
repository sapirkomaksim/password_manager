import os
import json
import base64
import getpass
from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

DB_FILE = "vault.dat"

class SecurityManager:
    def __init__(self):
        self.salt = None
        self.fernet = None

    def derive_key(self, master_password, salt):
        kdf = PBKDF2HMAC(
            algorithm=hashes.SHA256(),
            length=32,
            salt=salt,
            iterations=100_000,
        )
        return base64.urlsafe_b64encode(kdf.derive(master_password.encode()))

    def setup_new_vault(self, master_password):
        self.salt = os.urandom(16)
        key = self.derive_key(master_password, self.salt)
        self.fernet = Fernet(key)

    def load_existing_vault(self, master_password, salt_from_file):
        self.salt = salt_from_file
        key = self.derive_key(master_password, self.salt)
        self.fernet = Fernet(key)

    def encrypt_data(self, data_dict):
        json_data = json.dumps(data_dict)
        return self.fernet.encrypt(json_data.encode())

    def decrypt_data(self, encrypted_data):
        try:
            decrypted_json = self.fernet.decrypt(encrypted_data)
            return json.loads(decrypted_json.decode())
        except InvalidToken:
            return None

class Vault:
    def __init__(self):
        self.security = SecurityManager()
        self.data = {}
        self.filename = DB_FILE

    def save(self):
        if not self.security.salt:
            print("Помилка: Немає ключів шифрування!")
            return
        
        encrypted = self.security.encrypt_data(self.data)
        
        with open(self.filename, "wb") as f:
            f.write(self.security.salt + encrypted)
        print(" Дані збережено.")

    def load(self, password):
        if not os.path.exists(self.filename):
            return False

        try:
            with open(self.filename, "rb") as f:
                file_content = f.read()
            
            salt = file_content[:16]
            encrypted_data = file_content[16:]

            self.security.load_existing_vault(password, salt)
            decrypted = self.security.decrypt_data(encrypted_data)
            
            if decrypted is not None:
                self.data = decrypted
                return True
            else:
                return False
        except Exception as e:
            print(f"Помилка читання файлу: {e}")
            return False

    def add_password(self):
        print("\nДодавання запису")
        service = input("Назва сервісу (напр. instagram): ").strip()
        if not service:
            print("Порожня назва. Скасовано.")
            return

        username = input("Логін: ").strip()
        password = input("Пароль: ").strip()
        
        self.data[service] = {
            "username": username, 
            "password": password
        }
        self.save()
        print(f" Запис для '{service}' додано!")

    def show_all(self):
        if not self.data:
            print("\n Сховище порожнє.")
            return
        
        print("\nВаші паролі:   ")
        for service, info in self.data.items():
            if isinstance(info, dict):
                print(f" {service} | Логін: {info.get('username')} | Пароль: {info.get('password')}")
            else:
                print(f" {service}: (Старий формат даних, видаліть цей запис)")
        print("-" * 20)

def main():
    vault = Vault()
    
    if os.path.exists(DB_FILE):
        print(" Сховище знайдено.")
        while True:
            password = getpass.getpass("Введіть майстер-пароль: ")
            if vault.load(password):
                print("Вхід успішний!")
                break
            else:
                print("Невірний пароль. Спробуйте ще раз (або Ctrl+C для виходу).")
    else:
        print(" Вітаємо! Створіть нове сховище.")
        while True:
            p1 = getpass.getpass("Придумайте майстер-пароль: ")
            p2 = getpass.getpass("Повторіть пароль: ")
            if p1 == p2 and p1:
                vault.security.setup_new_vault(p1)
                vault.save()
                print("Сховище створено!")
                break
            else:
                print("Паролі не співпадають. Спробуйте ще раз.")

    while True:
        print("\nМеню:")
        print("1. Додати пароль")
        print("2. Показати всі паролі")
        print("3. Вихід")
        
        choice = input("Ваш вибір: ")
        
        if choice == "1":
            vault.add_password()
        elif choice == "2":
            vault.show_all()
        elif choice == "3":
            print("До побачення!")
            break
        else:
            print("Невідома команда.")

if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\nЗавершення роботи.")