"""
02_analyze_results.py
---------------------
Üç saldırının sonuçlarını birleştir, karşılaştırma tablosu ve grafik üret.

Çıktılar:
- results/summary_table.csv          (parola × algoritma tablosu)
- results/crack_rates_by_category.png (kategori bazlı kırılma sayıları)
- results/attack_time_comparison.png  (saldırı süresi karşılaştırması, log scale)
"""

import re
from pathlib import Path
import matplotlib.pyplot as plt
import pandas as pd


PROJECT_ROOT = Path(__file__).parent.parent
DATA_DIR = PROJECT_ROOT / "data"
RESULTS_DIR = PROJECT_ROOT / "results"


# Tüm sözlüğü (14.3M parola) tamamlama süresi (saniye)
# Kaynaklar:
# - MD5 saltsız: hashcat çalışma süresi 1 saniye (log_md5.txt)
# - MD5 + salt: hashcat çalışma süresi 5 saniye (log_md5_salt.txt)
# - bcrypt: hashcat'in Time.Estimated tahmini, ~36 gün
TIME_SECONDS = {
    "MD5 saltsiz": 1,
    "MD5 + salt": 5,
    "bcrypt cost=10": 36 * 24 * 3600,  # 36 gün saniyeye
}


def load_passwords():
    """passwords_reference.txt'yi oku, [(parola, kategori), ...] döndür."""
    passwords = []
    current_category = None
    ref_file = DATA_DIR / "passwords_reference.txt"
    with open(ref_file, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line.startswith("##"):
                match = re.match(r"##\s+(\w+)", line)
                if match:
                    current_category = match.group(1).lower()
            elif line and not line.startswith("#"):
                passwords.append((line, current_category))
    return passwords


def load_cracked(filename):
    """Hashcat çıktı dosyasından kırılan parolaları al.
    
    Format: en sondaki ':' sonrası parola.
    - cracked_md5.txt: hash:password
    - cracked_md5_salt.txt: hash:salt:password
    - cracked_bcrypt.txt: hash:password
    """
    cracked = set()
    filepath = RESULTS_DIR / filename
    if not filepath.exists():
        print(f"  UYARI: {filepath} bulunamadi")
        return cracked
    with open(filepath, "r", encoding="utf-8") as f:
        for line in f:
            line = line.rstrip("\n")
            if not line:
                continue
            parts = line.rsplit(":", 1)
            if len(parts) == 2:
                cracked.add(parts[1])
    return cracked


def build_summary_table(passwords, cracked_md5, cracked_md5_salt, cracked_bcrypt):
    """Karşılaştırma tablosunu DataFrame olarak kur."""
    rows = []
    for pw, cat in passwords:
        rows.append({
            "Parola": pw,
            "Kategori": cat,
            "MD5_saltsiz": "Kirildi" if pw in cracked_md5 else "-",
            "MD5_salt": "Kirildi" if pw in cracked_md5_salt else "-",
            "bcrypt": "Kirildi" if pw in cracked_bcrypt else "-",
        })
    return pd.DataFrame(rows)


def compute_stats(df):
    """Kategori × algoritma kırılma sayıları."""
    categories = ["weak", "medium", "strong"]
    phases = ["MD5_saltsiz", "MD5_salt", "bcrypt"]
    stats = {phase: {} for phase in phases}
    for phase in phases:
        for cat in categories:
            cat_rows = df[df["Kategori"] == cat]
            total = len(cat_rows)
            cracked = (cat_rows[phase] == "Kirildi").sum()
            stats[phase][cat] = (cracked, total)
    return stats, categories, phases


def plot_crack_rates(stats, categories, phases, output_path):
    """Gruplu bar chart: kategori × algoritma."""
    fig, ax = plt.subplots(figsize=(10, 6))
    x = list(range(len(categories)))
    width = 0.25
    colors = ["#e74c3c", "#f39c12", "#27ae60"]
    
    for i, phase in enumerate(phases):
        values = [stats[phase][cat][0] for cat in categories]
        bars = ax.bar([p + i * width for p in x], values, width,
                       label=phase, color=colors[i])
        for bar, val in zip(bars, values):
            ax.text(bar.get_x() + bar.get_width() / 2, val + 0.1,
                    str(val), ha="center", fontsize=10)
    
    ax.set_xticks([p + width for p in x])
    ax.set_xticklabels([c.upper() for c in categories])
    ax.set_ylabel("Kirilan parola sayisi (her kategoride toplam 10)")
    ax.set_title("Kategori Bazli Kirilma Sayilari (Hashcat + rockyou.txt)")
    ax.legend(title="Algoritma")
    ax.grid(axis="y", alpha=0.3)
    ax.set_ylim(0, 11)
    
    plt.tight_layout()
    plt.savefig(output_path, dpi=150)
    plt.close()


def humanize_seconds(secs):
    """Saniyeyi insan okumasi icin formatla."""
    if secs < 60:
        return f"{secs} saniye"
    if secs < 3600:
        return f"{secs/60:.0f} dakika"
    if secs < 86400:
        return f"{secs/3600:.1f} saat"
    return f"{secs/86400:.0f} gun"


def plot_attack_time(output_path):
    """Tüm sözlüğü taramak için geçen süre, log scale."""
    fig, ax = plt.subplots(figsize=(9, 6))
    labels = list(TIME_SECONDS.keys())
    values = list(TIME_SECONDS.values())
    colors = ["#27ae60", "#f39c12", "#e74c3c"]
    
    bars = ax.bar(labels, values, color=colors)
    ax.set_yscale("log")
    ax.set_ylabel("Tum sozlugu (14.3M parola) bitirme suresi (saniye, log olcek)")
    ax.set_title("Algoritmalar Arasi Saldiri Suresi (Hashcat, rockyou.txt)")
    ax.grid(axis="y", alpha=0.3, which="both")
    
    for bar, val in zip(bars, values):
        ax.text(bar.get_x() + bar.get_width() / 2, val * 3,
                humanize_seconds(val), ha="center", fontsize=11, fontweight="bold")
    
    ax.annotate(
        "MD5'e gore\n~3 milyon kat\nuzun",
        xy=(2, TIME_SECONDS["bcrypt cost=10"]),
        xytext=(1.3, 10_000),
        arrowprops=dict(arrowstyle="->", color="gray"),
        fontsize=10, ha="center"
    )
    
    plt.tight_layout()
    plt.savefig(output_path, dpi=150)
    plt.close()


def main():
    print("Sonuclar analiz ediliyor...\n")
    
    passwords = load_passwords()
    print(f"  Parola sayisi: {len(passwords)}")
    
    cracked_md5 = load_cracked("cracked_md5.txt")
    cracked_md5_salt = load_cracked("cracked_md5_salt.txt")
    cracked_bcrypt = load_cracked("cracked_bcrypt.txt")
    print(f"  MD5 saltsiz: {len(cracked_md5)} kirildi")
    print(f"  MD5 + salt:  {len(cracked_md5_salt)} kirildi")
    print(f"  bcrypt:      {len(cracked_bcrypt)} kirildi")
    
    df = build_summary_table(passwords, cracked_md5, cracked_md5_salt, cracked_bcrypt)
    csv_path = RESULTS_DIR / "summary_table.csv"
    df.to_csv(csv_path, index=False, encoding="utf-8")
    print(f"\nTablo kaydedildi: {csv_path.name}")
    
    print("\n=== KARSILASTIRMA TABLOSU ===")
    print(df.to_string(index=False))
    
    stats, categories, phases = compute_stats(df)
    print("\n=== KATEGORI BAZLI KIRILMA ORANLARI ===")
    for phase in phases:
        line = f"  {phase:14s}"
        for cat in categories:
            cracked, total = stats[phase][cat]
            line += f" | {cat}: {cracked}/{total}"
        print(line)
    
    rates_path = RESULTS_DIR / "crack_rates_by_category.png"
    plot_crack_rates(stats, categories, phases, rates_path)
    print(f"\nGrafik 1 kaydedildi: {rates_path.name}")
    
    time_path = RESULTS_DIR / "attack_time_comparison.png"
    plot_attack_time(time_path)
    print(f"Grafik 2 kaydedildi: {time_path.name}")
    
    print("\n" + "=" * 50)
    print("Analiz tamamlandi. Dosyalar results/ icinde.")
    print("=" * 50)


if __name__ == "__main__":
    main()