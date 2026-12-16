# FACTORY.md — Krilin Solo

> Draft generik. Mandate seat sengaja tidak memuat detail tugas apa pun;
> tugas spesifik hanya masuk lewat dispatch di room setelah kickoff.

## 1. Bentuk factory

Tiga coding-agent seats bekerja dalam satu room BAND Desktop pada satu
working directory yang sama:

| Seat | Peran | Mandate |
| --- | --- | --- |
| Planner | Memecah spec menjadi work item bernomor dengan acceptance criteria, merutekan handoff, mencatat keputusan | `mandates/planner.md` |
| Builder | Mengimplementasikan work item yang ditugaskan, menjalankan cek lokal, melaporkan bukti | `mandates/builder.md` |
| Checker | Memverifikasi hasil secara independen terhadap acceptance criteria, melaporkan lulus/gagal dengan bukti reproduksi | `mandates/checker.md` |

Runtime/model tiap seat dicatat apa adanya saat setup selesai
(diisi setelah readiness check lulus, bukan ditebak):

- Planner: BAND Desktop (antigravity-acp) / gemini-4-hydrogen — seat Connected, gate roster + messaging dua arah terverifikasi sebelum run
- Builder: BAND Desktop (antigravity-acp) / gemini-4-hydrogen — seat Connected, gate roster + messaging dua arah terverifikasi sebelum run
- Checker: BAND Desktop (antigravity-acp) / gemini-4-hydrogen — seat Connected, gate roster + messaging dua arah terverifikasi sebelum run

## 2. Alur kerja

1. Dispatch masuk ke room berisi spec lengkap dan acceptance criteria.
2. Planner menulis rencana bernomor; tiap item punya kriteria lulus yang bisa
   dicek, bukan sekadar “selesai”.
3. Builder mengerjakan satu item, menjalankan test/cek lokal, lalu handoff
   dengan ringkasan perubahan + bukti perintah yang dijalankan.
4. Checker memeriksa dari kondisi bersih (clone/checkout revisi yang sama),
   menjalankan cek berbasis kriteria, dan memberi verdict per kriteria.
5. Item gagal kembali ke Builder dengan langkah reproduksi; item lulus
   ditandai selesai oleh Planner. Loop berhenti saat semua kriteria lulus
   atau blocker dilaporkan apa adanya.

## 3. Aturan main

- Handoff selalu menyebut: tugas, file yang disentuh, perintah verifikasi,
  hasil yang diharapkan, dan hasil aktual.
- Tidak ada seat yang menandai pekerjaannya sendiri sebagai terverifikasi.
- Rahasia (API key, token, password) tidak pernah masuk repo, room export,
  atau video.
- Service akhir harus jalan dari container bersih tanpa network keluar;
  dependensi dikunci/pin dan langkah run ditulis di README repo.
- Kegagalan, restart seat, dan kuota habis dicatat jujur di dokumen ini,
  bukan disembunyikan.

## 4. Bukti yang disiapkan untuk submit

- Repo GitHub publik berisi kode, `FACTORY.md`, dan `mandates/`.
- Export room BAND Desktop (transcript penuh) dari room yang mengerjakan tugas.
- Video ≤5 menit: rekaman room saat factory bekerja + walkthrough hasil.
- Catatan waktu, model yang dipakai, dan biaya (target: $0, model gratis).

## 5. Hasil run (run report, honest)

### Submitted run

- **When:** 2026-12-16. Stage-1 dispatch at 13:55 UTC in a fresh room
  (`35600fc6-1480-4396-b4c4-f2c64597444d`); the dispatch was the only
  human input. All seats stopped at 14:04 UTC — about nine minutes of
  wall-clock work.
- **Seats/model:** planner, builder and checker, each Band Desktop
  (`antigravity-acp`) running `gemini-4-hydrogen` on the free tier.
  Roster and two-way `@handle` messaging between seats were verified
  before the run; the room log shows planner↔builder and
  planner↔checker exchanges in both directions.
- **What happened:** the planner delegated the complete stage-1 spec to
  the builder and the checker. The builder produced `stage-1/` (Python
  3.12 standard library only, SQLite-backed, `Dockerfile`, `RUN.md`,
  and its own unittest suite). The checker prepared an independent
  verification suite and static checklist without inspecting the
  builder's folder, and the planner asked it to run that verification
  against the working tree.
- **Failure — quota exhausted:** at 14:04 UTC the shared Antigravity
  free quota ran out ("Usage Limit Reached … reset in 6 days,
  11 hours", i.e. after the submission deadline). Every seat stopped:
  no checker verdict, no planner final report, and stages 2–4 were
  never started. One stage of work consumed the account's whole weekly
  free quota — that is the measured cost of this factory configuration,
  and the main design lesson: three seats on one shared free quota need
  a much leaner dispatch/effort budget, or separate quotas per seat.
- **Stage reached: stage 1 only.** This entry is submitted as such.

### Verification after the run (coordinator, no code changes)

- The builder's stage-1 unittest suite was re-run locally: **6/7 pass**.
  The single failure (`test_concurrency_50_in_flight_and_scale_latency`,
  plan size 500 vs the test's expected 150) is a wrong expectation in
  the builder's own test, not a service bug: per the spec's slot rules
  the plan fills up to the available slots, bounded by one upgrade per
  deployment+package, so 500 is the spec-correct answer. The code was
  **not** hand-edited to fix the test — hand-built code does not count,
  so `stage-1/` is exactly what the band produced.
- **Clean-container build not verified locally:** the VM has no Docker.
  The Dockerfile is `python:3.12-slim` with zero external dependencies
  and no outbound network need at runtime, which is why we expect gate 3
  to pass, but we have not proven it on this machine.

### Cost and usage

- **Spend: $0.** Free tier only; nothing was bought.
- `usage.json` is the unmodified output of `python -m harness usage`.
  That command reads Claude Code and Codex session logs only, so the
  Antigravity seats do not appear in it and it records no sessions for
  this run. Antigravity token usage is not recorded by the harness, so
  we report what we actually know — model `gemini-4-hydrogen`, ~9
  minutes wall clock (13:55–14:04 UTC), one weekly free quota consumed,
  $0 — and invent no token numbers.

### How the factory catches bad work (and where it fell short here)

- No seat verifies its own work: the checker builds its checks from the
  acceptance criteria, independently of the builder's folder, and
  verdicts are per criterion with reproduction steps. A failed verdict
  returns to the builder; criteria are never silently lowered.
- In this run that loop was cut short by the quota failure before the
  checker's verdict, so the one defect we know about (the builder's
  wrong test expectation) was found by the coordinator afterwards, not
  by the factory. We report that plainly rather than claim a review
  that never completed.
