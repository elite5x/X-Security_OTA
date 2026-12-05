# X-Security OTA mirror — hazırlık aşaması

**Henüz çalışan/yayıma hazır bir OTA beslemesi değildir.** Public release
oluşturulmadı; imzalama ve yayın işi bilinçli olarak yoktur. Hiçbir imza alt kümesi
“tüm ClamAV/YARA imzaları” olarak sunulmaz.

Hedef: X-Security Android istemcisine doğrulanmış, lisansı/provenance'ı belirli,
imzalı ve sürümlü tanım paketleri sağlamak. ClamAV senkronizasyonu yalnızca
cvdupdate/FreshClam ile; uyumsuz parser veya lisans durumu yayını durdurmalıdır.

## Bu branch'teki araçlar

- `.github/workflows/ota-preflight.yml`: salt-okunur hazırlık testleri;
  09:00 ve 18:00 UTC cron, manuel ve PR tetikleme. **Henüz upstream kontrolü
  yapmaz.** Eksik yeterlilikler nedeniyle cron/manuel koşusu görünür hata verir.
  GitHub schedule tam dakikada çalışma garantisi vermez; gecikebilir/atlanabilir.
- `tools/clamav_stage.py`: yerel CVD'yi sigtool ile doğrula, sonra unpack et;
  kaynak ve ayıklanan dosya hash envanteri çıkar. Gerçek sigtool testi bekliyor.
- `tools/package.py`: önceden parser/lisans onayı alınmış dosyalar için boyut,
  URL ve SHA-256 kontrolleriyle **imzasız aday** manifest üretir; yayınlamaz.
- `tests/`: çevrimdışı sözleşme ve doğrulama-sırası testleri.

```sh
python3 -m unittest discover -s tests -v
# Yalnızca önceden doğrulanmış bir dizin için; parser/lisans testi yerine geçmez:
python3 tools/package.py /path/to/qualified-data --version 2 --min-app 8 \
  --output /path/to/new-unsigned-definitions.json
```

Ayrıntılı keşif, gerçek ağ testlerindeki engeller, incelenen upstream kapsamı,
Android entegrasyonu ve tamamlanması gereken güvenlik kapıları:
[docs/STATUS.md](docs/STATUS.md). Linear: **ALI-51**.

## English

Preparation only, **not a production feed**. The read-only scheduled workflow
runs offline tests, then visibly blocks scheduled/manual qualification. No
upstream sync, Android integration, signing or release publication is enabled.
See the status document for the exact implemented scope and remaining gates.
Do not supply private keys through chat or commit them. First publication needs
an exact candidate/test report and explicit human approval.
