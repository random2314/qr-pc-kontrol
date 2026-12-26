# QR PC Kontrol — Kurulum ve Kullanım Rehberi

Bu proje iki ayrı sürümden oluşur:
1. **`pc_app/` (Bilgisayar Sürümü)**: Masaüstünde her seferinde rastgele, tek kullanımlık bir QR kod ve 6 haneli yedek PIN üretir. Güvenli HTTPS + WebSocket sunucusunu başlatır.
2. **`phone_app/` (Telefon Sürümü - PWA)**: QR okuyucu (canlı kamera + fotoğraf çekip okutma + PIN yedeği), canlı PC ekranı izleme, açık pencere listesi ve kilit/güç kontrollerini içerir.

## Hızlı Başlatma (Bilgisayar)

### Windows
`pc_app/start_windows.bat` dosyasına çift tıklayın. İlk çalıştırmada sanal ortamı (`.venv`) oluşturur, gerekli kütüphaneleri kurar ve uygulamayı açar.

### macOS / Linux
```bash
cd pc_app
chmod +x start_mac_linux.sh
./start_mac_linux.sh
```

> **Not**: Linux'ta `tkinter` kurulu değilse `sudo apt install python3-tk`, açık pencere başlıkları için isteğe bağlı olarak `sudo apt install wmctrl` kurabilirsiniz.

## Telefonu Bağlama

1. Telefon ve bilgisayarın **aynı Wi-Fi ağında** olduğundan emin olun.
2. Bilgisayarda açılan pencerede **rastgele QR kod** görünür.
3. Telefonun kamerasıyla doğrudan QR kodu okutabilirsiniz **veya** telefonda PC penceresinde yazan adresi (`https://192.168.x.x:8765/mobile`) açıp **Kamerayı Aç / Fotoğrafla Oku** ile okutabilirsiniz.
4. Kendinden imzalı HTTPS sertifikası nedeniyle tarayıcı ilk açılışta *"Güvenli değil / Gelişmiş → Devam Et"* uyarısı gösterebilir. Onaylayıp devam edin.
5. İsterseniz tarayıcı menüsünden **"Ana Ekrana Ekle"** diyerek telefon sürümünü normal bir uygulama gibi kurabilirsiniz.

## Güvenlik Özellikleri
- Her başlatmada, bağlantı kesildiğinde, **Yeni QR Oluştur** tuşuna basıldığında veya **120 saniye** dolduğunda rastgele yeni QR kod ve PIN üretilir.
- Bir QR kod eşleşme için **yalnızca bir kez** kullanılabilir; telefon bağlandığı anda o QR geçersiz olur.
- Tüm ekran ve kontrol verisi oturum anahtarı (`Bearer` token) ile doğrulanır.

## Kilit Açma / Kilitleme Hakkında Önemli Not
- **Uygulama Kilidi (`Ekranı Kilitle / Kilidi Aç`)**: PC ekranını tam ekran koyu kilit perdesiyle anında kapatır ve telefondan tek dokunuşla açar.
- **OS Oturumu Kilitle**: Windows/macOS/Linux'un gerçek işletim sistemi kilidini devreye alır. İşletim sistemleri güvenlik gereği şifreli oturum kilidinin üçüncü taraf bir uygulamayla şifresiz açılmasına izin vermez; bu durumda ekran uyandırılabilir ancak OS parolası/PIN'i PC'de girilmelidir.
