# Tinjauan cakupan 15 teknik privasi Frostgate

Tinjauan ini memetakan seluruh 15 teknik dari daftar yang diunggah ke kode Frostgate, bukan menyatakan semuanya sudah tersedia. Perubahan terbaru menambahkan kontrol opt-in `code_contract_only_enabled` untuk mereduksi blok kode Python, JavaScript/TypeScript, Go, dan C berpagar menjadi kontrak publik dan mengganti blok yang tidak didukung dengan penanda omission. Sebelumnya ditambahkan deteksi kandidat NIK/nomor ponsel Indonesia secara opt-in, kebijakan fail-closed untuk summarizer lokal, generator fixture lokal berbasis skema sederhana, serta utilitas k-anonymity terbatas untuk tabel JSONL terstruktur dengan opsi distinct l-diversity terbatas. Hasil validasi terbaru dirangkum di bagian akhir.

## Pembersihan dan penyamaran data

### 1. NER dan redaksi regex

**Status: parsial; deteksi NER belum ditambahkan.** Redaktor lokal yang sudah ada memakai pola rahasia dan heuristik entropi. Perubahan ini menambah pola opt-in untuk rentang 16 digit dan bentuk nomor ponsel Indonesia. Pola itu berjalan sebelum request dikirim melalui Chat, Responses, Anthropic/Gemini native, dan adapter yang diterjemahkan.

Pola angka hanya mengidentifikasi bentuk kandidat. Pola 16 digit bukan pemeriksaan checksum atau validasi NIK, dan pola telepon tidak memastikan nomor itu aktif atau milik seseorang. Nama, alamat, rekening, dan entitas bahasa alami lain tidak otomatis terdeteksi. Presidio merupakan contoh toolkit PII/NLP yang dapat menjadi prasyarat untuk evaluasi NER di kemudian hari, tetapi tidak dipasang atau dipanggil oleh perubahan ini. [1]

### 2. Tokenisasi reversibel dan pseudonimisasi

**Status: parsial dan aktif untuk pola yang terdeteksi.** `SessionVault` mengganti nilai terdeteksi dengan placeholder berurutan yang hanya berlaku untuk request tersebut; placeholder yang sama dapat dipulihkan setelah inspeksi keluaran. Pada endpoint agent, `agent_restore_secrets_mode` default `block_unsafe` hanya memulihkan placeholder di teks biasa dan memblokir URL, perintah, header, query, atau pengaturan environment yang dikenali guard. `placeholder_only` tidak memulihkan nilai, sedangkan `always` melewati guard konteks tersebut tetapi tetap menjalankan inspeksi egress akhir. Tes sintetis memeriksa pemulihan, blokir URL/query, dan metadata audit tanpa secret.

Ini adalah pseudonimisasi, bukan anonimisasi. Kunci pemetaan tetap berada di memori proses selama request dan `clear()` hanya menghapus referensi Python. Hal ini tidak menjamin penghapusan fisik memori, RAM-only, perlindungan dari swap, atau perlindungan terhadap dump proses. Teknik ini juga tidak dapat memulihkan nilai jika model mengubah atau menghilangkan placeholder.

### 3. k-anonymity dan generalisasi

**Status: parsial; utilitas lokal terbatas untuk tabel scalar JSONL tersedia, bukan transformasi prompt/proxy.** Perintah `frostgate k-anonymize --input JSONL_PATH --policy POLICY_JSON` menerima policy eksplisit berisi `k`, kolom quasi-identifier (QI), kolom identitas langsung yang dibuang, allowlist kolom keluaran, dan tingkat generalisasi deterministik yang dibatasi: integer bucket, date bucket, string prefix, category map eksplisit, atau wildcard. Aturan `date_bucket` menerima hanya tanggal kalender valid dalam format ISO persis `YYYY-MM-DD`, dengan `width_years` 1–1.000, lalu menghasilkan rentang tahun inklusif. Jika menjadi aturan pertama bagi suatu QI, `date_bucket` diterapkan ke semua baris sebelum pemeriksaan k/l sehingga tanggal mentah tidak lolos hanya karena kelas awal sudah cukup besar; level berikutnya tetap merupakan eskalasi saat diperlukan. Policy dapat secara opsional menyertakan `l_diversity` dengan ambang `l` dan kolom `sensitive_fields`. Engine menerapkan aturan **distinct l-diversity** yang terbatas: setiap kelas QI yang dirilis harus memiliki sedikitnya `l` nilai scalar JSON yang berbeda untuk masing-masing kolom sensitif yang dinyatakan. Jika kelas belum memenuhi ukuran `k` atau aturan distinct itu, engine mencoba tingkat generalisasi QI berikutnya; kelas yang masih gagal kemudian dihapus seluruhnya. Kolom sensitif harus ada di allowlist keluaran dan tidak boleh sekaligus menjadi QI. Semua kolom masukan harus diklasifikasikan; nilai non-scalar, kunci JSON duplikat, file/record berlebih, dan policy tak dikenal ditolak. Seluruh data divalidasi sebelum baris JSONL apa pun ditulis ke stdout; ringkasan stderr hanya berisi jumlah agregat. Pascakondisi ukuran kelas dan ambang distinct diperiksa kembali.

Jaminan yang diuji hanya berlaku pada **rilis hasil ini** dan QI yang **dideklarasikan**; generalisasi tanggal dan suppression tidak mencakup QI yang tidak dideklarasikan dan operator tetap harus mengetahui populasi pembanding, karena utilitas ini tidak menemukan keduanya otomatis. `date_bucket` menolak tanggal selain format kalender `YYYY-MM-DD`; bucket tahun bukan validasi bahwa semua faktor pengenal telah ditemukan. Tanpa opsi l-diversity, anggota satu kelas dapat memiliki nilai sensitif yang sama. Dengan opsi tersebut, pemeriksaan hanya menghitung nilai berbeda secara literal: ambang itu tidak mencegah distribusi yang sangat timpang atau nilai yang berbeda tetapi bermakna hampir sama, serta kolom sensitif tetap dirilis. Fitur ini tidak mengatasi linkage dengan sumber luar atau akumulasi beberapa rilis, tidak menyatakan hasil representatif bagi populasi yang lebih luas, dan bukan Differential Privacy. Tidak ada dukungan prompt bebas atau klaim untuk keseluruhan dataset organisasi. Panduan NIST tentang de-identifikasi menekankan perlunya menilai risiko re-identifikasi dan utilitas, bukan hanya mengubah format nilai. [2]

### 4. Differential Privacy untuk teks

**Status: tidak diterapkan; penggantian sinonim atau penambahan noise embedding tidak disebut DP.** Implementasi ini tidak menetapkan unit privasi, relasi adjacency, mekanisme acak yang terukur, parameter epsilon/delta, atau pencatatan komposisi. Mengubah kata menjadi sinonim atau mengganggu vektor tanpa mekanisme dan analisis formal bukan bukti Differential Privacy. Standar evaluasi DP perlu diterapkan pada mekanisme serta seluruh rangkaian rilis, bukan disimpulkan dari adanya noise. [3]

## Teknik khusus kode program

### 5. Pemindaian secret berbasis regex dan entropi

**Status: parsial dan aktif.** Pemindaian lokal mencakup sejumlah pola kredensial dan kandidat berentropi tinggi sebelum penerusan. Pola PII Indonesia yang baru tetap opt-in. Unit dan integrasi memakai nilai sintetis serta provider tiruan; tidak ada prompt atau secret yang dikirim ke provider nyata atau scanner eksternal.

Pemindaian heuristik dapat melewatkan format yang belum dikenal dan menghasilkan false positive. Ini bukan cakupan setara Gitleaks/TruffleHog untuk seluruh riwayat Git, file, atau indeks repository, dan belum menulis pengganti `os.getenv(...)` ke dalam kode.

### 6. Obfuscation AST dan penggantian identifier

**Status: parsial dan opt-in.** Transformasi blok kode berpagar sudah terhubung ke jalur Chat dan adapter yang diterjemahkan. Parser/grammar bersifat opsional; ketika tidak tersedia, teks tetap tidak berubah. Transformasi bukan jaminan bahwa program tetap berperilaku sama. Nama publik, atribut, refleksi, string, macro, dan kontrak lintas modul dapat membuat penggantian identifier mengubah semantik. Komentar tidak dihapus oleh implementasi ini. Dokumentasi Python sendiri membedakan AST abstrak dari sumber teks asli; dukungan parser tidak membuktikan kesetaraan program. [4]

Demo offline menggunakan secret sintetis dan tidak menghubungi provider. Pada lingkungan pemeriksaan ini parser Tree-sitter opsional tidak tersedia, sehingga langkah penggantian AST dilewati. Fitur tidak boleh dipasarkan sebagai transformasi 100% syntax- atau behavior-preserving.

Kontrol terpisah `code_contract_only_enabled` (opt-in) tidak melakukan penggantian nama: ia mereduksi blok kode Python, JavaScript/TypeScript (termasuk JSX/TSX), Go, dan C berpagar menjadi tanda tangan publik. Python memakai `ast` stdlib; JS/TS/Go/C memakai `tree-sitter` dan grammar yang menjadi dependensi inti. Body, default, komentar, docstring, import, decorator, inisialisasi, dan deklarasi privat/tidak diekspor dihapus sesuai bahasanya: JS/TS hanya ekspor publik, Go hanya identifier huruf besar, C hanya fungsi non-static dan tipe bernama. Blok bahasa lain/malformed/terlalu besar/tidak ditutup diganti dengan penanda omission; blok yang didukung tanpa deklarasi publik mendapat penanda `[frostgate: no public declarations]`. Fence yang tidak ditutup memperlakukan sisa teks sebagai isi blok dan menggantinya. Fence di dalam blockquote dan list ikut dikenali, termasuk fence pada baris penanda list dan kontainer campuran; indentasi struktural ber-tab pada baris fence, kontainer, dan body diperluas ke tab stop empat kolom. Varian mirip fence yang bukan fence CommonMark valid (misalnya penanda list tanpa spasi, lima spasi atau lebih setelah penanda list, indentasi berlebih, atau fence yang terdorong menjadi indented code) gagal-tertutup menjadi `[frostgate: code block omitted]` sampai closing fence yang cocok atau akhir input. Info string opening fence dinormalisasi menjadi penanda fence dan label bahasa yang dikenali, serta closing fence hanya menerima spasi/tab ASCII setelah penanda. Kontrol ini hanya mengenali fence Markdown valid CommonMark dan varian mirip fence yang gagal-tertutup; prosa biasa, inline code, indented code tanpa baris pembuka mirip fence, file tanpa fence, dan payload ter-encode tidak diubah. Tanda tangan, tipe, anotasi, dan field publik tetap dapat membocorkan struktur domain; output bukan program yang dapat dijalankan. Lihat [contract-only code reduction](code-contract-only.md).

### 7. Program slicing dan isolasi konteks

**Status: belum diterapkan sebagai program slicing.** Tidak ada analisis dependensi semantik yang memilih irisan fungsi minimum atau menyusun mock data secara otomatis. Tool baca/cari repository yang sudah ada bukan program slicing. Memotong fungsi tanpa mempertimbangkan global state, import, tipe, closure, konfigurasi, dan efek samping dapat menghasilkan konteks yang salah. Teknik ini menunggu antarmuka file/fungsi bertipe dan pengujian terhadap dependensi aktual. Reduksi kontrak kode berpagar (`code_contract_only_enabled`) adalah data minimization deterministik, bukan program slicing dan bukan jaminan bahwa logika internal tidak dapat disimpulkan dari tanda tangan publik.

## Kriptografi dan data sintetis

### 8. Format-Preserving Encryption FF1/FF3-1

**Status: belum diterapkan.** Tidak ada FPE, pengelolaan kunci FPE, atau validasi domain format dalam proxy. NIST SP 800-38G Revision 1 yang dirujuk masih berstatus draft publik kedua. Draft ini menghapus FF3 dari spesifikasi revisi dan mengubah persyaratan FF1, jadi rancangan perlu menetapkan algoritma dan versi spesifik, jenis field, alfabet/domain, panjang, kebijakan kunci, serta batas pemakaian. Jangan gunakan penggantian angka biasa sebagai pengganti enkripsi format-preserving. [5]

### 9. Pembuatan data sintetis

**Status: parsial; generator fixture lokal berbasis skema eksplisit tersedia.** Perintah `frostgate synthetic-data` menerima skema JSON kecil dan menghasilkan JSONL tanpa membaca contoh atau dataset sumber. Cakupan hanya mencakup object dengan properti string, integer, number, dan boolean; angka harus dibatasi rentang atau enum, string mendukung rentang panjang atau enum, jumlah record dibatasi, dan seed opsional membuat hasil berulang. Seed tersebut bukan sumber keacakan kriptografis.

Generator ini bukan sistem statistik, bukan de-identifikasi, dan tidak memberi jaminan anonimitas atau Differential Privacy. Generator tidak menilai utilitas atau kemiripan distribusi. Enum dan konstanta dalam skema disalin ke hasil, jadi jangan masukkan nilai asli/sensitif ke skema. Pembuatan data sintetis untuk distribusi kompleks maupun dari data nyata tetap belum diterapkan. NIST menyarankan evaluasi risiko dan utilitas untuk konteks rilis yang relevan. [2]

### 10. Homomorphic Encryption dan SMPC

**Status: belum diterapkan.** Gateway tidak melakukan inferensi atau komputasi atas ciphertext dengan HE/SMPC. Ini bukan lapisan redaksi teks yang dapat ditambahkan hanya dengan mengenkripsi prompt: perlu protokol/model yang kompatibel, pembagian kunci, operasi yang didukung, komposisi hasil, serta pengukuran biaya dan latensi. Library seperti Microsoft SEAL adalah pustaka komputasi homomorfik, bukan adapter transparan untuk API chat umum. [6]

## Arsitektur pemrosesan

### 11. Proxy privasi hybrid lokal-cloud

**Status: parsial; summarizer lokal aktif untuk satu pesan user terakhir pada jalur yang didukung.** Saat diaktifkan, ringkasan loopback Ollama dipanggil untuk teks user terakhir yang melewati ambang karakter pada Chat Completions, Responses, serta adapter Anthropic/Gemini yang aktif. Local Ollama menerima teks masukan yang sudah melewati redaksi Frostgate. Pengaturan `hybrid_summarize_scope` dan mode `all` belum diterapkan; summarizer tidak merangkum seluruh riwayat, pesan system, atau output tool.

Perubahan ini menetapkan `hybrid_summarize_fail_closed: true` secara default. Jika teks memenuhi ambang tetapi Ollama gagal, mengembalikan ringkasan kosong/sama, atau mengembalikan teks yang lebih panjang, request diblokir sebelum provider dipanggil. Mengubah opsi ke `false` secara eksplisit mengizinkan teks asli diteruskan. Prompt pendek tetap diteruskan tanpa ringkasan. Ringkasan lokal dapat menghilangkan batasan penting atau mengubah makna, dan loopback bukan jaminan privasi terhadap proses lokal lain. [7]

### 12. Split inference dan perturbasi vektor

**Status: belum diterapkan.** Frostgate tidak membagi lapisan model antara perangkat dan provider, dan tidak mengirim embedding yang diberi noise. Noise pada vektor tanpa definisi sensitivitas, adjacency, mekanisme, parameter privasi, dan pengujian komposisi tidak memberi jaminan DP. Implementasi memerlukan model dengan antarmuka split-inference yang disepakati serta evaluasi risiko rekonstruksi dan utilitas; itu berbeda dari menambahkan noise acak ke embedding arbitrer. [3]

### 13. Dekomposisi prompt dan pembagian tugas multi-API

**Status: belum ada orkestrasi multi-provider.** Kode memiliki helper perencanaan terbatas, tetapi tidak mengirim bagian prompt ke provider terpisah lalu menggabungkan jawaban. Pemotongan pesan berdasarkan panjang atau batas paragraf tidak menjamin bahwa satu provider kehilangan gambaran sistem; konteks silang dapat mengungkapkannya. Implementasi perlu dekomposisi semantik eksplisit, persetujuan tujuan/provider, kontrak data minimum, penanganan kegagalan, dan pemeriksaan lokal atas hasil gabungan. Klaim “tidak ada provider yang mengetahui gambaran utuh” belum didukung.

### 14. Local RAG dengan penyaringan chunk

**Status: belum diterapkan sebagai RAG lokal.** Tool project read/search yang tersedia bukan indeks embedding RAG dan tidak memiliki pipeline chunk retrieval khusus. Tidak ada vector store, kebijakan metadata per chunk, atau peredaksi sebelum pengiriman chunk. Jika RAG ditambahkan, filter akses, sumber dokumen tidak tepercaya, prompt injection dalam retrieval, dan kebocoran antar-tenant harus ditangani sebagai bagian desain; panduan OWASP RAG menguraikan ancaman pada retrieval dan output. [8]

### 15. Confidential Computing dan TEE

**Status: belum diterapkan.** Frostgate tidak mengendalikan perangkat keras provider, konfigurasi enclave, attestation, atau kunci workload. Localhost, TLS, klaim provider, maupun opsi zero-data-retention tidak membuktikan bahwa RAM/VRAM proses cloud terlindungi dari seluruh pihak. TEE memerlukan dukungan perangkat keras dan layanan, konfigurasi workload, verifikasi attestation, serta threat model yang menyatakan batas perlindungannya. Intel TDX adalah teknologi platform tertentu, bukan fitur yang dapat dijanjikan oleh proxy ini tanpa deployment yang memverifikasinya. [9]

## Perubahan yang dapat diuji dan keputusan batas

Perubahan sebelumnya menambahkan dua pengaturan validasi ketat: `indonesian_pii_redaction_enabled` nonaktif secara default, dan `hybrid_summarize_fail_closed` aktif secara default. Pekerjaan ini menambahkan `frostgate synthetic-data`, utilitas lokal satu-kali yang hanya memproses skema eksplisit dan menulis JSONL ke stdout, serta `frostgate k-anonymize` untuk transformasi tabel JSONL lokal di luar jalur proxy. Policy k-anonymity kini secara opsional dapat mensyaratkan distinct l-diversity untuk kolom sensitif yang dinyatakan; ini tetap bukan bagian dari jalur proxy. Kandidat angka Indonesia diteruskan ke redaktor umum sehingga placeholder dan pemulihan tetap request-scoped. Redaksi kandidat dihubungkan ke Chat, Responses, adapter Chat yang diterjemahkan, serta jalur native.

Tes baru memakai NIK/nomor ponsel sintetis dan provider tiruan. Uji ringkasan memalsukan respons lokal dan memverifikasi bahwa mode strict tidak menghubungi provider eksternal, sementara mode passthrough hanya terjadi bila pengaturan fail-open dinonaktifkan secara eksplisit. Hasil aktual seluruh suite, lint, type-check, demo offline, dan pemeriksaan diff dicatat saat validasi akhir.

Yang ditunda bukan dianggap selesai: NER produksi, penerapan k-anonymity pada prompt bebas atau alur proxy, DP-Text formal, program slicing, FPE, generator data sintetis berbasis distribusi kompleks atau data sumber, HE/SMPC, split inference, orkestrasi multi-provider, local RAG, dan TEE. Masing-masing memerlukan desain, dependensi, atau infrastruktur berbeda dan tidak dapat diberi jaminan hanya dengan menambahkan nama opsi konfigurasi.

## Validasi

`.venv/bin/python -m pytest -q` lulus dengan **556 tes**. `ruff check src tests`, `ruff format --check src tests`, `mypy src`, `python -m compileall -q src tests`, dan `git diff --check` juga lulus. Tes baru mencakup reduksi kontrak Python, JavaScript/TypeScript (termasuk JSX/TSX), Go, dan C berpagar, omission blok bahasa lain/malformed/oversized/unterminated, fallback saat parser tidak tersedia, validasi konfigurasi, capabilities, audit count, serta wiring pada Chat, Responses, native Anthropic, native Gemini, adapter terjemahan, dan agent dengan provider tiruan. Demo `frostgate k-anonymize` memakai fixture sintetis lokal (`k=3`, `l=2`, 6 input, 3 dirilis, 3 disuppress) dan memastikan ID langsung tidak ada di JSONL hasil; output stdout dapat diparse sebagai tiga baris JSON, sementara ringkasan tidak memuat nilai sensitif. Tes meliputi generalisasi, penghapusan ID, suppression kelas penuh, penggabungan untuk memenuhi ambang distinct, tipe scalar yang berbeda, k lebih besar dari jumlah record, NaN/Infinity, nested/non-scalar dan JSON duplikat, batas ukuran masukan, serta pascakondisi k/l-diversity. Tidak ada tes atau demo yang mengirim prompt/secret ke provider hidup maupun scanner eksternal.

## Referensi

[1]: https://github.com/data-privacy-stack/presidio "Presidio PII detection and anonymization repository"
[2]: https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-188.pdf "NIST SP 800-188 De-Identifying Government Datasets"
[3]: https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-226.pdf "NIST SP 800-226 Guidelines for Evaluating Differential Privacy Guarantees"
[4]: https://docs.python.org/3/library/ast.html "Python AST documentation"
[5]: https://csrc.nist.gov/pubs/sp/800/38/g/r1/2pd "NIST SP 800-38G Revision 1 Second Public Draft"
[6]: https://github.com/microsoft/SEAL "Microsoft SEAL homomorphic encryption library"
[7]: https://github.com/ollama/ollama/blob/main/docs/api.md "Ollama API documentation"
[8]: https://cheatsheetseries.owasp.org/cheatsheets/RAG_Security_Cheat_Sheet.html "OWASP RAG Security Cheat Sheet"
[9]: https://www.intel.com/content/www/us/en/developer/tools/trust-domain-extensions/overview.html "Intel Trust Domain Extensions overview"
