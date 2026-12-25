# usbnet-gate

Açık kaynak **USB-over-network ağ geçidi** — USB Network Gate (Electronic Team) ile aynı işi
yapan, sürücüsüz bir eşdeğer: yerel USB cihazını ağ üzerinden paylaş, uzak bilgisayarda
gerçek USB aygıtı gibi kullan.

> **Tasarım notu:** USB Network Gate kendi çekirdek sürücülerini (vuhub/fusbhub/eusbstub)
> kurar. Bu proje **kernel sürücüsü gerektirmez**: her iki uçtaki sanal/gerçek USB aygıt
> katmanı için zaten açık kaynak + imzalı olan **USB/IP** yığınını (`usbipd-win`, `usbip-win2`
> VHCI) kullanır; aradaki taşıma katmanı (kimlik doğrulama, şifreleme, sıkıştırma, keşif,
> listeleme) bu projenin kendi protokolüdür.

## Mimari

```
 SUNUCU PC                                                   İSTEMCİ PC
 ┌───────────────────────────┐                        ┌───────────────────────────┐
 │  gerçek USB cihazı        │                        │  usbip-win2 VHCI          │
 │        │ (usbipd bind)     │                        │  (WHQL imzalı sürücü)     │
 │  usbipd-win  TCP 3240     │                        │      ▲  USB/IP (loopback) │
 │        ▲  USB/IP          │                        │  usbnet-gate istemci      │
 │  usbnet-gate sunucu       │  kendi protokolümüz    │  (127.0.0.1:3241)         │
 │  (paylaşım portu)         │◄══════════════════════►│      │                    │
 └───────────────────────────┘  TLS 1.3 + HMAC + zlib └───────────────────────────┘
                                    / lz4 + CRC32
   Keşif: UDP 5474 (sorgu) → UDP 5475 (yanıt)
   Liste: TCP 5473  (JSON)
```

- **Sunucu**: paylaşılan cihazı yerel `usbipd` sunucusundan `OP_REQ_IMPORT` ile alır, URB
  akışını kendi çerçevelerimize sarıp paylaşım portundan istemciye verir.
- **İstemci**: uzak paylaşıma bağlanır (parola/şifreleme), cihaz kaydını alır, yerel bir
  **USB/IP sunucusu** açar. Yerel VHCI (`usbip attach --remote=127.0.0.1 --busid=1-1`) buraya
  bağlanır; cihaz Windows'ta normal sürücüsüyle numaralanır.

## USB Network Gate karşılığı

| USB Network Gate (9.0.2236) | usbnet-gate | Durum |
|---|---|---|
| `share-usb-port 1:1 --tcp=3777 --auth --crypt --compress --compress-type=N` | `usbnet share --busid 1-1.2 --port 3777 --password … --crypt --compress --compress-type 1\|2` | ✅ |
| `show-shared-usb` / TCP 5473 listesi | `usbnet enumerate --server host:5473` | ✅ |
| UDP 5474 keşif + 5475 yanıt | `usbnet discover` + sunucu keşif yanıtlayıcı | ✅ |
| parola ile bağlantı doğrulama (HMAC) | `AUTH` satırı, HMAC-SHA256(challenge) | ✅ |
| trafik şifreleme (OpenSSL 1.0.2 k) | TLS 1.3 (rustls) | ✅ |
| sıkıştırma: zlib (boyut) / lz4 (hız) | zlib / lz4 (çerçeve bayrağı) | ✅ |
| otomatik yeniden bağlanma | `--auto-reconnect` | ✅ |
| izolasyon (session/user), RDP/Citrix kanalı | — | ❌ kapsam dışı |
| lisans/aktivasyon | — | ❌ kapsam dışı |
| **GUI** (`UsbConfig.exe`: menü, iki sekme, diyaloglar, etkinlik günlüğü, durum çubuğu) | `usbnet-gui.exe` (tkinter) + `usbnet.exe daemon` (denetim 127.0.0.1:5475, JSON) | ✅ |
| geri arama (callback) bağlantısı | — | ❌ v0.2 |
| kernel sürücüsü (vuhub/fusbhub/eusbstub) | USB/IP (`usbipd-win` + `usbip-win2`) | açık kaynak, imzalı |

## Protokol özeti

**El sıkışma** (metin, `\n` sonlu; TLS isteğe bağlı):

```
C: UNGATE 1
S: OK <device-json-b64> <A,Z,type> <challenge-hex>
C: AUTH <hmac-sha256(parola, challenge) hex>         (yalnız auth bayrağı varsa)
S: OK
S: [KIND_DEV çerçevesi: cihaz kaydı JSON]
```

**Çerçeve** (20 bayt başlık + yük):

```
magic "UNF1" | kind u8 | flags u8 | rsv u16 | seq u32 | len u32 | crc32(payload) u32 | payload
flags: bit0 = sıkıştırılmış, bit1 = 1 ise lz4 (0 ise zlib)
kind:  1 URB akışı · 2 UNLINK · 3 PING · 4 PONG · 5 BYE · 6 DEV
```

yük = USB/IP PDU baytları (`CMD_SUBMIT`, `RET_SUBMIT`, …), 32 KiB parçalarla.

## Önkoşullar (önce bunu okuyun)

`usbnet.exe` tek başına **sanal USB aygıtı yaratan bir çekirdek sürücüsü içermez**; o işi açık kaynak
USB/IP yığını yapar. Bu yüzden:

| Nerede | Gerekli | Neden |
|---|---|---|
| **Sunucu PC** (cihazın takılı olduğu) | `usbipd-win` (kurulu + `usbipd` servisi çalışıyor) ve cihaz için `usbipd bind --busid <X>` | cihazı sürücüsünden alıp USB/IP'e verir |
| **İstemci PC** (cihazı kullanacak) | `usbip-win2` VHCI sürücüsü + `usbip.exe` | yerel USB/IP ucunu gerçek USB aygıtına çevirir |

```powershell
winget install --exact dorssel.usbipd-win    # sunucu tarafı
sc start usbipd                              # servis kapalıysa (yönetici)
usbipd list                                  # busid'leri gör
usbipd bind --busid 1-1.2                    # cihazı paylaşıma aç (yönetici)
usbnet.exe doctor                            # her şeyi denetler + kendini sınar
usbnet.exe demo                              # sürücüsüz kendi kendine sınama (3 senaryo)
```

`usbnet.exe`'yi çift tıklamak **hiçbir şey yapmaz** (komut satırı aracıdır, konsoldan çalıştırın).
Hata mesajları Türkçe ve nedeni söyler; `doctor` hangi parçanın eksik olduğunu listeler.

## Kullanım

```bash
cargo build --release
usbnet doctor        # önkoşullar + kendini sınama
usbnet demo          # sürücüsüz 3 senaryo

# sunucu: yerel USB/IP cihazlarını listele
usbnet devices --usbip 127.0.0.1:3240

# sunucu: 1-1.2 busid'li cihazı 3777'de paylaş (parola + TLS + lz4)
usbnet share --busid 1-1.2 --port 3777 --desc "VAS5054A" \
             --password gizli --crypt --compress --compress-type 2

# istemci: uzak paylaşıma bağlan, yerel USB/IP ucu 3241'de aç
usbnet connect --remote 192.168.1.50:3777 --password gizli --crypt \
               --listen 127.0.0.1:3241 --local-busid 1-1

# ardından (usbip-win2 yüklüyse):
#   usbip.exe attach --remote=127.0.0.1 --busid=1-1

# sunucudaki paylaşımları listele / ağda ara
usbnet enumerate --server 192.168.1.50:5473
usbnet discover --seconds 3
```

## GUI (masaüstü)

UNG'nin `UsbConfig.exe` + `UsbService.exe` ayrımı gibi: **servis** (`usbnet.exe daemon`) paylaşımları ve
uzak bağlantıları yönetir, **GUI** (`usbnet-gui.exe`) denetim kanalından (127.0.0.1:5475, tek satır JSON)
konuşur. GUI servisi yoksa kendisi başlatır.

```bat
usbnet-gui.exe            :: masaüstü arayüzü (servisi otomatik başlatır)
usbnet-gui.exe --demo     :: örnek satırlarla görsel deneme (servis gerekmez)
usbnet.exe daemon         :: servisi elle çalıştır (isteğe bağlı: --control 127.0.0.1:5475 --usbip 127.0.0.1:3240)
```

Arayüz: menü (Dosya · Paylaş · Bağlan · Görünüm · Yardım), araç çubuğu, iki sekme
(**Yerel USB cihazları** / **Uzak USB cihazları**), durum çubuğu (`Durum: …` + `In/Out`),
ayrı **Etkinlik günlüğü** penceresi; diyaloglar: Paylaşım seçenekleri (TCP port, açıklama, parola,
şifreleme, sıkıştırma zlib/lz4, uzaktan kesme izni), Sunucu ekle, Parolayla bağlan, Hakkında.

![gui](gui/ekran.png)

## Testler

```bash
cargo test
```

- 13 birim testi: çerçeve, CRC, zlib/lz4, base64, el sıkışma (doğru/yanlış parola), USB/IP
  kayıt ve URB kodekleri, tünel round-trip, relay.
- 6 uçtan uca testi (`tests/e2e.rs`): sahte `usbipd` → sunucu → tünel → istemci → sahte VHCI.
  Senaryolar: düz; zlib+parola; TLS+lz4+parola; yanlış parola reddi; bilinmeyen busid;
  listeleme + UDP keşif. **Kernel sürücüsü gerekmez.**

## Lisans

MIT — bkz. [LICENSE](LICENSE).
