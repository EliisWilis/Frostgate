# Frostgate — fitur agent API dan debugging

## Tujuan
Memusatkan kontrak AI API yang dipakai seluruh coding agent melalui satu gateway OpenAI-compatible, tanpa menambahkan provider tersembunyi, fallback diam-diam, atau melemahkan LLM Guard.

## Implementasi
- Pertahankan tiga kontrak publik yang sudah berjalan: `GET /v1/models`, `POST /v1/chat/completions`, dan `POST /v1/responses`.
- Tambahkan `GET /v1/frostgate/capabilities` sebagai discovery endpoint authenticated yang hanya mengembalikan metadata non-rahasia tentang provider terpilih, model, protokol, streaming buffering, tool-call pass-through, dan status guard.
- Tambahkan test kontrak endpoint dan test bahwa authentication tetap berlaku.
- Perbaiki error static typing pada egress firewall dan custom provider routing.
- Import seluruh skill dari `manus-agency-skills` ke `skills/agency-*` tanpa metadata `.git`; pertahankan `skills/reverse-engineer-anything` sebagai skill REA proyek.
- Tambahkan fondasi opsional untuk tool API read-only: operasi `GET` ber-endpoint tetap, kredensial `FROSTGATE_TOOL_*` diinjeksi lokal, dan hasil dibatasi serta diperiksa sebelum masuk kembali ke konteks model. Fondasi ini tidak memilih vendor/API tertentu; operasi baru memerlukan endpoint dan skema yang dipercaya di konfigurasi privat.

## Batasan keamanan
API key upstream tetap hanya di proses gateway/keyring. Endpoint capability tidak mengembalikan credential, prompt, response, filesystem path, atau audit content. LLM Guard tetap opt-in dan fail-closed ketika aktif.

## Struktur
- `src/frostgate/app.py`: route dan pipeline security.
- `src/frostgate/routing/privacy_router.py`: allowlisted provider transport.
- `src/frostgate/egress/egress_firewall.py`: output policy checks.
- `tests/`: regression dan contract tests.
- `skills/`: skill proyek, REA, dan skill agency yang diimpor.
- `docs/agent-integrations.md`: protocol caveats dan konfigurasi agent.
