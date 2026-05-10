# OmniGuard

OmniGuard, PyQt6 ile tasarlanmış kırmızı-siyah temalı bir Siber Güvenlik Operasyon Merkezi masaüstü uygulamasıdır. İlk sürümde şu ana sekmeler var:

- Temel Bilgiler: ağ, sistem, donanım, depolama, batarya, ekran, saat ve Python bilgileri.
- Ağ Analizi: nmap/python-nmap ile LAN cihazları, güçlü hostname çözümleme, güncel OUI fallback marka tespiti, servis/banner bilgileri, akıllı port risk skoru ve görsel topoloji haritası.
- Paket İzleyici: Scapy ile DNS, şifresiz HTTP, TCP, UDP, ARP, ICMP olaylarını canlı izleme, protokol filtresi ve PCAP dışa aktarma.
- Zafiyet Denetçisi: dengeli güvenlik skoru, güncelleme/firewall/şifre politikası denetimi, açık portlar, dış bağlantılar, kullanıcı/yetki, son girişler, FIM SHA256, şüpheli process, persistence, IOC, yazılım envanteri, CPE+paket sürümü doğrulamalı NVD CVE eşleştirmesi ve HTML/PDF rapor.

Uygulama veri uydurmaz. Okuyamadığı, izin alamadığı veya ilgili araç/paket eksik olan alanlarda `Kullanılamıyor`, `Bilinmiyor` veya hata mesajını gösterir.

## Kurulum

Windows PowerShell:

```powershell
cd "C:\Users\ardan\OneDrive\Desktop\Python Projects\OmniGuard"
.\.venv\Scripts\python.exe main.py
```

Windows CMD:

```bat
cd /d "C:\Users\ardan\OneDrive\Desktop\Python Projects\OmniGuard"
.venv\Scripts\python.exe main.py
```

Alternatif olarak proje klasöründeki `run.cmd` dosyasını çalıştırabilirsin.

Ilk kez kurulum gerekirse:

```powershell
cd "C:\Users\ardan\OneDrive\Desktop\Python Projects\OmniGuard"
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
```

Kali Linux:

```bash
cd OmniGuard
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
sudo apt install nmap
sudo python main.py
```

## Notlar

- Ağ Analizi sekmesinde servis versiyonu için sistemde `nmap` kurulu olmalı. `python-nmap` yalnızca Python bağlayıcısıdır; nmap binary'sinin de kurulu olması gerekir.
- Ağ Analizi hostname için nmap DNS, reverse DNS, mDNS/Avahi ve NetBIOS yardımcılarını dener. Sisteminde `avahi-utils` veya `samba-common-bin` varsa cihaz adları daha iyi çözümlenir.
- Windows'ta paket dinleme için Npcap gerekir. Kali'de paket izleme ve monitor mod işlemleri için uygulamayı root yetkisiyle çalıştırmak gerekebilir.
- Zafiyet Denetçisi ilk çalışmada `audit_data/fim_baseline.json` oluşturur. Sonraki denetimlerde kritik dosya/registry hedeflerinin SHA256 değişimlerini raporlar.
- NVD CVE doğrulaması internet ister. API anahtarı opsiyoneldir ama rate limit durumunda faydalı olur. OmniGuard keyword tahmini yapmak yerine desteklenen paketler için CPE ve kurulu paket sürümü aralığını eşleştirir.
- Public IP bilgisi internet üzerinden `api.ipify.org` ile okunur; erişim yoksa alan boş/ulaşılamaz kalır.
- Portların kırmızı işaretlenmesi zafiyet kanıtı değildir; sadece Telnet, FTP, SMB, RDP gibi daha dikkatli incelenmesi gereken yüzeyleri belirtir.
- Sadece sahibi olduğun veya test iznin olan ağlarda kullan.

## Ağ Analizi Özellikleri

- Hostname güçlendirme: nmap, reverse DNS, mDNS/Avahi, NetBIOS ve socket FQDN kaynakları birleştirilir.
- Marka tespiti: `manuf` veritabanına ek olarak Apple, Intel, Castlenet, Samsung, VirtualBox, Raspberry Pi ve benzeri yaygın OUI fallback listesi kullanılır.
- Akıllı risk skoru: açık port sayısı, servis türü, banner, ürün/sürüm ve bazı bilinen CVE sinyalleri birlikte değerlendirilir.
- Port detayları: her açık port için risk nedeni, CVE/lookup ipucu ve düzeltme önerisi gösterilir.
- Topoloji haritası: gateway merkezli görsel ağ haritası, cihazları risk seviyesine göre renklendirir.

## Paket İzleyici Özellikleri

- Canlı trafik kartları: Toplam Paket, TCP, UDP, DNS, HTTP, ARP, ICMP ve Şüpheli ARP.
- Protokol filtresi: Tümü, HTTP, DNS, TCP, UDP, ARP ve ICMP.
- DNS sorgularini alan adiyla, HTTP isteklerini host ve ilk satirla gosterir.
- ARP için aynı IP adresinde MAC değişimi görürse Şüpheli ARP sayacını artırır ve olayı kırmızı işaretler.


## Paket İzleyici ve eth0 Kapsamı

OmniGuard, yalnızca seçilen ağ arayüzüne gerçekten ulaşan paketleri analiz edebilir. VM içindeki `eth0` çoğu kurulumda NAT veya sanal switch arkasındadır; bu yüzden genellikle yalnızca Kali, host Windows makinesi ve broadcast trafiği görünür. Telefon, tablet veya başka LAN cihazlarının HTTP/HTTPS trafiği normal switch/router topolojisinde bu sanal karta kopyalanmaz.

Tüm LAN trafiğini yetkili şekilde izlemek için OmniGuard'ın trafiğin geçtiği noktada çalışması gerekir: router/AP üzerinde paket yakalama, bridge/gateway konumu, yönetilebilir switch port mirror veya TAP gibi bir gözlem noktası kullanılmalıdır. HTTPS ve WPA/WPA2 içerikleri ayrıca şifreli olabilir; uygulama şifreli içerikleri kırmaz, yalnızca yakalanabilen DNS/SNI/HTTP sinyallerini gösterir.

## Zafiyet Denetçisi Özellikleri

- Dengeli güvenlik skoru ve kritik/yüksek/orta/düşük risk kartları.
- Eksik güncelleme kontrolü: Linux apt, Windows hotfix/Windows Update servis durumu.
- Firewall denetimi: Windows Firewall, ufw/firewalld/nftables.
- Şifre politikası: Windows `net accounts`, Linux `/etc/login.defs`, pam_pwquality, faillock, sudo ve kullanıcı durum kontrolleri.
- Kullanıcı/yetki ve son giriş hareketleri: UID 0/sudo grupları, Windows administrators, `last` veya Security Event 4624.
- Yerel açık portlar ve dış established bağlantılar: psutil ile gerçek soket verisi, protokol/servis/PID/process detayı.
- Dosya bütünlüğü: Linux `/etc/passwd`, `/etc/group`, `/etc/sudoers`, `/etc/ssh/sshd_config`, `/etc/crontab`; Windows hosts dosyası ve Run registry anahtarları.
- Şüpheli process ve persistence kontrolü: temp dizinden çalışan process, encoded PowerShell, netcat/socat gibi araç adları, cron/systemd/Run key/scheduled task sinyalleri.
- IOC kontrolü: `audit_data/ioc.txt` dosyasına IP/domain/hash satırları eklenirse mevcut bulgularla karşılaştırılır.
- Yazılım sürüm analizi ve opsiyonel NVD API CVE doğrulaması.
- Her risk satırında net "Neden Riskli" ve "Nasıl Düzeltilir" açıklaması.
- HTML ve PDF güvenlik raporu çıkarma.
