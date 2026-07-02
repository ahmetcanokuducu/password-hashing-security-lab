"""
01_generate_hashes.py
---------------------
Üç aşamalı parola hashleme deneyi için hash dosyalarını üretir.

Aşama 1: MD5 (saltsız)
Aşama 2: MD5 + salt
Aşama 3: bcrypt (cost=10)

Çıktı dosyaları siber-projesi/data/ klasörüne yazılır.
Bu dosyalar hashcat ile saldırı için kullanılacak.
"""

import hashlib
import os 
import bcrypt
from pathlib import Path #dosya yollarını plartformdan bağımsız kullanmak için


# Proje kök klasörü (bu script scripts/ içinde, bir üst klasör proje kökü)
PROJECT_ROOT = Path(__file__).parent.parent 
DATA_DIR = PROJECT_ROOT / "data" #"PROJECT_ROOT yoluna 'data' alt klasörünü ekle" demek.
DATA_DIR.mkdir(exist_ok=True) #"data" klasörü yoksa oluştur varsa hata verme


# Test parolaları: üç kategori
PASSWORDS = {
    "weak": [
        "123456",
        "password",
        "qwerty",
        "admin",
        "letmein",
        "monkey",
        "abc123",
        "iloveyou",
        "dragon",
        "sunshine",
    ],
    "medium": [
        "ahmet123",
        "fenerbahce",
        "galatasaray",
        "mehmet1990",
        "zeynep2003",
        "istanbul34",
        "password1",
        "qwerty123",
        "football2024",
        "Master2024",
    ],
    "strong": [
        "K9#mP$2qLn!7wX",
        "R3@vBt7&Yz#nQ4",
        "h8$Nx2!pKvL9@m",
        "T6%fGq3#WzJ5&p",
        "Xp4!nR7@Hb9$Yk",
        "m2#Qt8&Vn5!Lz3",
        "P9!kFx@7Rb#Yn4",
        "wQ3$Lm7#Bp!9Kx",
        "nZ8&Tr4@Hq!5Vy",
        "yK7#Px@3MnL$9w",
    ],
}


def all_passwords():
    """Tüm parolaları kategori bilgisiyle birlikte düz liste olarak döndür."""
    result = []
    for category, pw_list in PASSWORDS.items():
        for pw in pw_list:
            result.append((pw, category))
    return result


def generate_md5_plain():
    """Aşama 1: Saf MD5 (saltsız) hash'leri üret."""
    output_file = DATA_DIR / "hashes_md5.txt" #"...\data\hashes_md5.txt" 
    with open(output_file, "w", encoding="utf-8") as f:
        for pw, category in all_passwords():
            h = hashlib.md5(pw.encode("utf-8")).hexdigest() #.hexdigest, 32 karakter, hex string
            f.write(h + "\n")
    print(f"  [OK] {output_file.name} yazildi ({sum(len(v) for v in PASSWORDS.values())} hash)")


def generate_md5_salted():
    """Asama 2: MD5(parola + salt) hash'leri uret.
    
    Hashcat mode 10 formati: hash:salt (her satirda)
    Her parola icin rastgele 8 byte salt, hex string olarak.
    """
    output_file = DATA_DIR / "hashes_md5_salt.txt"
    with open(output_file, "w", encoding="utf-8") as f:
        for pw, category in all_passwords():
            salt = os.urandom(8).hex()
            combined = pw + salt
            h = hashlib.md5(combined.encode("utf-8")).hexdigest()
            f.write(f"{h}:{salt}\n")
    print(f"  [OK] {output_file.name} yazildi (her satir: hash:salt)")


def generate_bcrypt_hashes():
    """Asama 3: bcrypt hash'leri uret.
    
    bcrypt cikti formati: $2b$10$<22-char-salt><31-char-hash>
    Salt ve cost bcrypt'in icinde, ayrica saklamaya gerek yok.
    """
    output_file = DATA_DIR / "hashes_bcrypt.txt"
    cost = 10 #ilerde değiştirmek istersek pratik olsun. hem print satırında da lazım. :)
    with open(output_file, "w", encoding="utf-8") as f:
        for pw, category in all_passwords():
            h = bcrypt.hashpw(pw.encode("utf-8"), bcrypt.gensalt(rounds=cost))
            f.write(h.decode("utf-8") + "\n")
    print(f"  [OK] {output_file.name} yazildi (cost={cost})")


def save_password_reference():
    """Parolalarin duz metin halini kaydet (referans icin)."""
    output_file = DATA_DIR / "passwords_reference.txt"
    with open(output_file, "w", encoding="utf-8") as f:
        f.write("# Parola referans listesi (kategori | parola)\n")
        f.write("# Bu dosya hashcat tarafindan kullanilmaz, sadece insan okumasi icin\n\n")
        for category, pw_list in PASSWORDS.items():
            f.write(f"## {category.upper()} ({len(pw_list)} parola)\n")
            for pw in pw_list:
                f.write(f"{pw}\n")
            f.write("\n")
    print(f"  [OK] {output_file.name} yazildi (referans)")


if __name__ == "__main__":
    total = sum(len(v) for v in PASSWORDS.values()) #toplam parola sayısını hesapla
    print(f"Toplam {total} parola hashleniyor...\n")
    
    print("Asama 1: MD5 saltsiz")
    generate_md5_plain()
    
    print("\nAsama 2: MD5 + salt")
    generate_md5_salted()
    
    print("\nAsama 3: bcrypt (cost=10)")
    print("  Not: bcrypt yavas oldugu icin bu asama 5-10 saniye surer...")
    generate_bcrypt_hashes()
    
    print("\nReferans dosyasi kaydediliyor...")
    save_password_reference()
    
    print("\n" + "=" * 50)
    print("Tamamlandi! Dosyalar siber-projesi/data/ icinde.")
    print("=" * 50)