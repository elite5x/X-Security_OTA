# X-Security OTA mirror — hazırlık aşaması

**Henüz çalışan/yayıma hazır bir OTA beslemesi değildir.** Public release
oluşturulmadı; imzalama ve yayın işi bilinçli olarak yoktur. Hiçbir imza alt kümesi
“tüm ClamAV/YARA imzaları” olarak sunulmaz.

Hedef: X-Security Android istemcisine doğrulanmış, lisansı/provenance'ı belirli,
imzalı ve sürümlü tanım paketleri sağlamak. ClamAV senkronizasyonu yalnızca
cvdupdate/FreshClam ile; uyumsuz parser veya lisans durumu yayını durdurmalıdır.

## Bu branch'teki araçlar

- `.github/workflows/ota-preflight.yml`: salt-okunur hazırlık testleri;
  09:00 ve 18:00 UTC cron, manuel ve PR tetikleme. **Upstream kontrolü opt-in’dir:** `OTA_ACQUISITION_ENABLED=true` ile FreshClam +
  sabit Forge Full değerlendirme işi açılır. Kapalıysa disabled durumunu bildirir;
  sürekli kasıtlı kırmızı cron üretmez.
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

## Infrastructure v1 ilerleme

- `tools/acquire.py`: gerçek FreshClam senkronizasyonu, Git dışında cache,
  kaynak/araç envanteri, sabit Forge Full ve güvenli ZIP açma.
- `tools/ParserQualificationTest.kt`: tam SHA’ya sabit Android parser testi;
  GitHub runner’da build/unit test görevi (henüz çalıştırılmadı).
- `tools/plan.py`: doğrulanmış önceki manifest için no-op/sürüm planlama API’si.
- `tools/probe_metadata.py`: `OTA_METADATA_PROBE_URL` ile gerçek runner endpoint
  testi; Android host listesini değiştirmez ve imza doğrulaması yerine geçmez.
- 18 yerel test geçti; gerçek veri/Android yeterliliği ve Client entegrasyonu
  henüz tamamlanmadı. Ayrı Client oturumu/PR’si gerekiyor.

## English

Preparation only, **not a production feed**. The read-only scheduled workflow
runs offline tests, then visibly blocks scheduled/manual qualification. Opt-in FreshClam/Forge acquisition and pinned Android parser qualification are
implemented but not yet run on a public runner. Android feed integration, signing
and publication remain incomplete/disabled.
See the status document for the exact implemented scope and remaining gates.
Do not supply private keys through chat or commit them. First publication needs
an exact candidate/test report and explicit human approval.

### İmzasız inceleme kapısı

`tools/review.py` parser çıktısını Client commit’i ve aday hash’leriyle eşler;
rapor/lisans eksikse yalnızca engel raporu üretir, payload dışa aktarmaz.
`evaluate=true` manuel workflow girdisi gerçek edinimi talep eder; imzalama/yayın
anlamına gelmez. Ayrı pinned Client baseline CI görevi build/unit testlerini
çalıştırır; bu görev Client feed entegrasyonunun tamamlandığını göstermez.
