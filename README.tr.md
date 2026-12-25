# PowerShellParser

[English](README.md) · **Türkçe**

PowerShellParser, Windows'un sakladığı PowerShell komutlarını ve scriptlerini gösterir, gizlenmiş olanları çözer ve şüpheli olanları işaretler. Hiçbirini çalıştırmaz. FiveM ve diğer oyunlarda manuel PC kontrolü için yapıldı.

made by Nors

## Kullanım
`build\PowerShellParser.exe`'yi çalıştır. Windows yönetici izni ister, çünkü event loglar ve diğer kullanıcıların dosyaları korumalıdır. Windows 10 veya 11 (64 bit) yeterli, başka bir şey gerekmez.

## Neleri okur
| Kaynak | Nedir |
|---|---|
| History | Tüm kullanıcıların PowerShell penceresine yazdığı komutlar. Dosya sırayı tutar ama saati tutmaz: sadece son komutun saati bellidir |
| Script blocks | Event logdaki scriptler (event 4104), parçaları birleştirilmiş halde. Ek loglama açık değilse Windows sadece şüpheli bulduklarını kaydeder |
| Commands | Event logdaki tek tek komutlar (event 4103 ve 800) |
| Starts | PowerShell'in nasıl başlatıldığı ve ne zaman kapandığı (event 400, 403 ve 600) |
| Transcripts | PowerShell transcript dosyalarındaki komutlar |
| Script files | Kullanıcıların Masaüstü, İndirilenler, Belgeler, Temp ve PowerShell klasörlerindeki `.ps1`, `.psm1` ve `.psd1` dosyaları. Saat son değişikliktir, çalıştırma değil |

Kendi event loguna yazıyorsa PowerShell 7 de okunur.

Aynı kullanıcının aynı kaynaktaki aynı komutu tek satırdır; kaç kez çalıştığı detaylarda yazar. History'de her satır ayrı kalır.

## Bulgular
Kırmızı ve sarı komutlarda bulgu vardır. Listenin altındaki detaylar neden daha yakından bakılması gerektiğini söyler: indirilip çalıştırılan kod, silinen izler, kapatılan koruma, gizli pencere, hile ile ilgili kelimeler ve benzeri. **Bulgu tek başına kanıt değildir.** Normal programlar ve tweak araçları da bu komutların bazılarını kullanır.

Gizlenmiş yazı katman katman çözülür: `-EncodedCommand`, Base64, GZip, Deflate, karakter kodları, birleştirilmiş ve formatlanmış yazı, ters tırnak ve `^`. Şifreleme ve XOR çözülmez.

## Filtreler
**Suspicious**, **Removes traces**, **Script not on disk** ve **Since logon** birlikte açıkken hepsi uymalıdır. Kaynaklardan (**History**, **Script blocks** ...) birinin uyması yeter.

## PowerShell Bypass
Bu buton kayıtların silindiğine ya da hiç yazılmadığına dair izleri arar: silinmiş veya boş history dosyası, temizlenmiş, silinmiş veya kapatılmış event log, geç başlayan log, logda görünmeyen PowerShell başlatmaları, event log servisi, policy ayarları, iz silen komutlar ve PowerShell 2.0. FAIL açık bir işarettir, WARN "daha yakından bak" demektir.

## Kontroller
- Bir satıra tıklayınca tam komut, çözülmüş hali ve değerleri altta görünür. X veya Esc bu paneli kapatır, çift tık yeniden açar. **Copy** komutun tamamını kopyalar.
- Kopyalanmış dosyaları okumak için `.evtx`, history, transcript veya script dosyasını, bir klasörü ya da `.zip`'i pencereye sürükle. `PowerShellParser.exe <yol>` da aynısını yapar. **Back to this PC** geri döner.
- Tuşlar: F5 yenile · Ctrl+F ara · Ctrl+C seçili satırı kopyala · Enter detaylar · oklar, PgUp, PgDn, Home, End gez · Esc kapat.

Program beklenmedik şekilde kapanırsa exe'nin yanına `PowerShellParser-error.txt` yazar.

## Derleme
Dış kütüphane kullanmaz, sadece Windows'un kendi parçaları. MinGW-w64 ile `build.bat` (Windows) veya `./build_mingw.sh` (Linux).

- `src/core`: çözme, kayıtları okuma, bulgular. `tests/selftest.cpp` bunları test eder.
- `src/win`: event loglar, dosyalar, bypass kontrolleri ve pencere.
