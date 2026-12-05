# Valorant Dükkan Kontrolü

Valorant'a girmeden günlük dükkanını, Gece Pazarı'nı, öne çıkan paketi ve bakiyeni
tarayıcıda gösteren küçük bir yerel uygulama (Windows).

- Şifren uygulamaya **hiç girilmez**: Riot'un kendi sayfasında giriş yaparsın, oturum çerezlerini uygulamaya yapıştırırsın.
- Çerezler bilgisayarında, Windows hesabına bağlı olarak **şifrelenmiş** saklanır. Her seferinde yeniden giriş gerekmez.
- Ek kütüphane gerekmez: yalnızca Python standart kütüphanesi.

> **Uyarı:** Bu proje Riot Games ile bağlantılı değildir ve Riot tarafından onaylanmamıştır.
> Riot'un resmi olmayan uç noktalarını kullanır. Bu, Riot'un kullanım şartlarının gri alanındadır.
> Riot uç noktaları değiştirirse çalışmayı bırakabilir. Kullanım riski sana aittir.

## Kurulum

1. [Python 3.10+](https://www.python.org/downloads/) kur.
2. Depoyu indir: `git clone` ya da **Code → Download ZIP**.
3. `baslat.bat` dosyasına çift tıkla (ya da `python app.py`). Tarayıcıda `http://127.0.0.1:8765` açılır.

## İlk giriş (bir kez)

1. Uygulamadaki **Riot'a giriş yap** butonuyla giriş yap. **"Oturumu açık tut"** kutusunu işaretle.
2. Giriş yaptığın sekmede `F12` → **Network** → **Preserve log** kutusunu işaretle. Filtre **All** olsun.
3. Uygulamadaki **Giriş adresini kopyala** ile adresi kopyala, **aynı sekmenin** adres çubuğuna yapıştırıp Enter'a bas.
4. Network'te `authorize` diye filtrele → `authorize?redirect_uri=…` isteği → **Headers** → **Request Headers** →
   `cookie:` satırının **tamamını** kopyala.
5. Uygulamaya yapıştır → **Kaydet ve bağlan**.

Sonraki açılışlarda dükkan doğrudan görünür. Riot oturumu sonlandırırsa (şifre değişikliği,
"tüm cihazlardan çıkış", tarayıcıda Riot'tan çıkış yapmak) bu adımları tekrarlaman gerekir.

## Güvenlik

| Konu | Nasıl ele alınıyor |
| --- | --- |
| Çerezlerin saklanması | Windows **DPAPI** ile şifrelenir. Anahtar Windows kullanıcı hesabındır; dosya başka bir bilgisayarda veya kullanıcıda çözülemez. |
| Saklama yeri | `%LOCALAPPDATA%\ValorantMarketChecker\ssid.bin` (proje klasörü dışında, depoya girmez, OneDrive'la senkronize olmaz). |
| Sunucu erişimi | Yalnızca `127.0.0.1`'e bağlanır; ağdaki başka cihazlar erişemez. |
| Başka sitelerin yerel API'yi çağırması | Her açılışta üretilen rastgele anahtar (`X-App-Token`) ve `Host` başlığı kontrolü (DNS rebinding'e karşı). |
| Sayfaya sızma | Çerezler ve jetonlar tarayıcıya hiç gönderilmez; loglara yalnızca çerez **isimleri** yazılır. |
| Çıkış | **Çıkış** butonu kayıtlı dosyayı siler. |

Güvenlik sonuçta senin Windows hesabına bağlıdır: hesabına erişebilen biri uygulamayı da kullanabilir.

**Cookie satırını kimseyle paylaşma**: şifren kadar hassastır. Hata bildirirken bile ekleme.

## Dosyalar

| Dosya | Görev |
| --- | --- |
| `app.py` | Yerel web sunucusu |
| `riot_client.py` | Çerezle yeniden giriş, dükkan/cüzdan istekleri, valorant-api.com kataloğu |
| `secure_store.py` | DPAPI ile şifreli saklama |
| `index.html` | Arayüz |
| `baslat.bat` | Tek tıkla başlatma |

Skin isimleri ve görselleri topluluk tarafından sağlanan [valorant-api.com](https://valorant-api.com)'dan alınır.

## Lisans

[MIT](LICENSE)
