# Parola Hashleme Algoritmalarının Saldırı Direnci Karşılaştırması

BBZ-306 Siber Güvenlik dersi dönem projesi. MD5 (saltsız), MD5 + salt ve bcrypt
algoritmalarının parola saklama güvenliği açısından karşılaştırılması; hashcat
ile pratik sözlük saldırısı deneyi.

## Proje Özeti

30 test parolası (10 zayıf, 10 orta, 10 güçlü) üç farklı yöntemle hashlendi ve
her biri hashcat 7.1.2 ile aynı sözlük saldırısına (rockyou.txt, 14.3M parola)
tabi tutuldu.

| Algoritma | Hashcat hızı | Tüm sözlüğü tarama süresi | Kırılan (30 parola) |
|---|---|---|---|
| MD5 saltsız | 11.9 MH/s | 1 saniye | 16/30 |
| MD5 + salt | 43.3 MH/s (raw) | 5 saniye | 16/30 |
| bcrypt cost=10 | 92 H/s | ~36 gün | 10/30 (7 dk içinde) |

Ana bulgu: Salt, rainbow table saldırılarını engeller ama sözlük/brute force
saldırılarını durdurmaz — sadece yavaşlatır. bcrypt'in cost factor mekanizması
ve memory-hard yapısı, saldırıyı pratik olarak ekonomik olmayan hale getirir.

## Proje Yapısı

```
├── data/                      Hash dosyaları ve parola referansı
│   ├── hashes_md5.txt
│   ├── hashes_md5_salt.txt
│   ├── hashes_bcrypt.txt
│   └── passwords_reference.txt
├── scripts/
│   ├── 01_generate_hashes.py  Hash üretim scripti
│   └── 02_analyze_results.py  Sonuç analizi + grafik üretimi
├── results/
│   ├── cracked_*.txt          Hashcat'in kırdığı parolalar
│   ├── log_*.txt               Hashcat çalıştırma logları
│   ├── summary_table.csv
│   └── *.png                   Karşılaştırma grafikleri
├── wordlists/                 (rockyou.txt burada olmalı, repoda yok — bkz. Kurulum)
└── tools/                     (hashcat burada olmalı, repoda yok — bkz. Kurulum)
```

## Kurulum

1. Python 3.10+ kurulu olmalı.
2. Bağımlılıkları kur:
   ```
   pip install bcrypt matplotlib pandas
   ```
3. [hashcat](https://hashcat.net/hashcat/) indirip `tools/` klasörüne çıkar.
4. [rockyou.txt](https://github.com/brannondorsey/naive-hashcat/releases/download/data/rockyou.txt)
   indirip `wordlists/` klasörüne koy.

## Çalıştırma

```bash
python scripts/01_generate_hashes.py
python scripts/02_analyze_results.py
```

Hashcat saldırıları (örnek, MD5 saltsız için):

```powershell
cd tools/hashcat-7.1.2
.\hashcat.exe -m 0 -a 0 ../../data/hashes_md5.txt ../../wordlists/rockyou.txt -o ../../results/cracked_md5.txt --potfile-disable
```

Diğer aşamalar için `-m` parametresini değiştir: `10` (MD5+salt), `3200` (bcrypt).

## Etik Not

Bu proje yalnızca kendi üretilen test parolaları üzerinde, izole ve kontrollü
bir ortamda gerçekleştirilmiştir. Gerçek kullanıcı verisi, izinsiz sistem veya
kampüs ağı kullanılmamıştır. Amaç eğitimseldir; parola güvenliği farkındalığı
ve savunma mekanizmalarının anlaşılmasına yöneliktir.

## Kaynaklar

- van Oorschot, P. C. *Computer Security and the Internet: Tools and Jewels* (2nd ed.), Bölüm 3.
- Provos, N., & Mazières, D. (1999). *A Future-Adaptable Password Scheme*.
- [hashcat](https://hashcat.net/hashcat/)
- [rockyou.txt wordlist](https://github.com/brannondorsey/naive-hashcat)
