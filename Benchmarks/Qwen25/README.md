# Apple Silicon üzerinde Qwen2.5 karşılaştırması

Bu test [standart Python MLX-LM](https://github.com/ml-explore/mlx-lm) ile SwiftCryptEngine'in aynı 4 bit ağırlıklarla saniyede kaç token ürettiğini ölçer. Her iki motor da Metal kullanır. Karşılaştırma, her iki motorda da etkin olan KV önbelleğiyle yapılır.

## Çalıştırma

Apple Silicon Mac, macOS 14 veya üzeri, Swift 6.4 destekli Xcode, Metal araçları ve arm64 Python 3.11 veya üzeri gerekir. Önerilen Python sürümü 3.12. Terminali Rosetta kullanmadan açıp proje kökünde çalıştırın.

```bash
bash Benchmarks/Qwen25/run.sh
```

İlk çalıştırmada betik Python bağımlılıklarını `.build/qwen25-venv` içine kurar, MetalRunner'ı Xcode ile Release modunda derler ve Hugging Face önbelleğine yaklaşık 880 MB'lık [Qwen2.5-1.5B-Instruct-4bit](https://huggingface.co/mlx-community/Qwen2.5-1.5B-Instruct-4bit/tree/main) sürümünü indirir. Varsayılan Python uygun değilse `PYTHON=python3.12 bash Benchmarks/Qwen25/run.sh` kullanın.

[Model sürümü](https://huggingface.co/mlx-community/Qwen2.5-1.5B-Instruct-4bit/commit/8b403126fc14f14cfc99bb4cfa72ecbc129ea677) sabittir. Betik [model.safetensors dosyasının yayımlanmış SHA-256 değerini](https://huggingface.co/mlx-community/Qwen2.5-1.5B-Instruct-4bit/blob/main/model.safetensors) ve [model yapılandırmasını](https://huggingface.co/mlx-community/Qwen2.5-1.5B-Instruct-4bit/blob/main/config.json) kontrol eder. Aynı sürüm zaten diskteyse `--model` ile güvenilir yerel klasörü belirtin. Bu seçenek Hugging Face model indirmesini atlar. Derleme ve Python bağımlılıkları ilk kurulumda yine ağ erişimi gerektirebilir.

```bash
bash Benchmarks/Qwen25/run.sh \
  --model "$HOME/Models/Qwen2.5-1.5B-Instruct-4bit" \
  --prompt-tokens 128 1024 4096 --tokens 256 --runs 10 --warmups 2 \
  --output "$HOME/qwen25-mac.json"
```

Gerçek bir iş yükünü denemek için UTF-8 metin dosyası da verebilirsiniz. Aşağıdaki komut, dosyanın tamamına modelin sohbet şablonunu bir kez uygular. Bu modda `--prompt-tokens` kullanmayın.

```bash
bash Benchmarks/Qwen25/run.sh --prompt-file ./istem.txt --tokens 128 --runs 6
```

Raporlar varsayılan olarak `benchmark-results/qwen25-*.json` içine yazılır. Betik mevcut dosyayı değiştirmez. **Rapor, istem ve yanıt token kimliklerini içerir.** Bu değerlerden metin geri okunabilir. Hassas içerik barındıran raporları paylaşmayın.

## Ölçüm yöntemi

- Varsayılan iki test, sohbet şablonuyla birlikte 128 ve 1024 giriş tokenı kullanır. Sayıları sırayla yazma talimatının önüne sabit uzunlukta bağlam eklenir. Bu kontrollü iş yükünün yanında kendi görevlerinizi de deneyin.
- Tokenizer her istem için tek bir kimlik dizisi oluşturur. Python bu diziyi kendi modeline ve uzun süre çalışan Swift sürecine gönderir. İki model bellekte kalır. İstekler sırayla çalışır. Her istekte yeni KV önbelleği açılır. Ölçümden önce diğer motorun GPU işinin bitmesi beklenir.
- Her iki motor da tek istek, greedy seçim, 512 tokenlık ön işleme parçaları ve varsayılan 128 çıktı tokenı kullanır. `--prefill` ile parça boyutunu 1–2048 arasında ayarlayabilirsiniz. Toplam uzunluk 32.768 tokenı geçemez. Çıktı en az iki token olmalıdır. İş yükünü sabitlemek için yalnızca bu testte EOS sonrasında da üretim sürer. Bu ölçüm yanıt kalitesini değerlendirmez.
- Python, MLX-LM 0.32.2'nin `generate_step` yordamını doğrudan çağırır. Swift, MLX Swift 0.33.1 ile `MLXLanguageModel.generate` çağrısını kullanır. İki taraf da MLX 0.32.5 tabanında çalışır. Benchmark, Metal üzerinde ağırlıkların kendi hassasiyetini korur. Zamanlayıcı her süreçte model yükleme, metni tokenlara ayırma, JSON iletişimi ve metne dönüştürmeyi dışarıda bırakır.
- Her girdi uzunluğu için iki motor birer kez ısınır. Ardından altı ölçüm çifti alınır. İlk çiftte MLX-LM, sonraki çiftte Swift önce çalışır. Böylece her motor eşit sayıda ilk sırayı alır. `--runs` en az 2 ve çift, `--warmups` en az 1 olmalıdır.

## Rapor nasıl okunur?

| Alan | Anlamı |
|---|---|
| `firstMs` | Çağrının başlangıcından ilk tokenın kullanıcı koduna teslimine kadar geçen süre. İstemin işlenmesini içerir. |
| `decodeMs` | İlk token ile son tokenın teslimi arasındaki süre. |
| `tokensPerSecond` | Her turda `1000 × (çıktı sayısı − 1) / decodeMs`. Daha yüksek değer daha hızlı üretim demektir. |
| `tokensPerSecondMAD` | Tur hızlarının kendi medyanlarından mutlak sapmalarının medyanı. Dalgalanmayı gösterir. |
| `totalMs` | Üretim çağrısından sıradaki son GPU işleminin tamamlanmasına kadar geçen süre. Son tokendan sonra kalan hesapları da içerir. |
| `throughputRatio` | Swift'in medyan token/sn değeri bölü MLX-LM'in medyan token/sn değeri. |
| `verifiedGainPercent` | Tüm ölçümlerde tokenlar aynıysa `100 × (throughputRatio − 1)`. Pozitifse Swift, negatifse MLX-LM daha hızlıdır. |
| `swiftWins` | Swift'in daha hızlı olduğu ölçüm çiftlerinin sayısı. |

İki motorun ve tüm ölçüm turlarının çıktı kimlikleri ilk MLX-LM dizisiyle karşılaştırılır. Fark varsa `identicalIDs` false, `verifiedGainPercent` null olur. `firstMismatchIndex` ilk farklı tokenın sıfırdan başlayan konumudur. Ham hızlar görülebilir. Bu durumda eşdeğer çıktı için hız kazancı doğrulanmamıştır. Eşitlik kontrolü istatistiksel anlamlılık testi değildir.

Sonuçları her istem uzunluğu için ayrı okuyun. Cihazı güç kaynağına bağlayın ve diğer ağır GPU işlerini kapatın. İki model aynı anda bellekte olduğundan macOS bellek baskısını ve takas kullanımını izleyin. Fark dalgalanma düzeyindeyse daha çok turla tekrarlayın.

## Geliştirici kontrolleri

İstatistik ve girdi denetim testlerinde Python standart kitaplığı yeterlidir.

```bash
python3 -B -m unittest discover -s Benchmarks/Qwen25
```

Linux CPU için çevrimdışı bütünleşme kontrolü, bağımlılıklar kurulduktan sonra depodaki TinyQwen dosyalarını kullanır. Apple Silicon performans raporu üretmez. Swift için OpenBLAS, LAPACKE ve gfortran kurulu olmalıdır.

```bash
python3 -m venv .build/qwen25-test
.build/qwen25-test/bin/python -m pip install -r Benchmarks/Qwen25/requirements.txt 'mlx[cpu]==0.32.5'
export SPM_CUDA=0 OPENBLAS_NUM_THREADS=4
swift build --build-system native -c release --package-path Examples/MetalRunner
HF_HUB_OFFLINE=1 .build/qwen25-test/bin/python Benchmarks/Qwen25/benchmark.py \
  --smoke --runner Examples/MetalRunner/.build/release/MetalRunner
```
