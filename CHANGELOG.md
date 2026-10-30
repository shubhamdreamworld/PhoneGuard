# Changelog

## 1.2.0 — 2026-10-30

Feature release (versionCode 4): the stalkerware list is real, history export can be encrypted and restored, and the
weekly digest from roadmap R1 ships. No new permissions, no network code, no library bumps.

### Added
- **Stalkerware indicator list.** `assets/db/stalkerware.json` now carries 613 package names and 472 signing-certificate
  SHA-1 fingerprints from 149 families, converted from the Echap *Stalkerware Indicators of Compromise* list
  (`ioc.yaml`, github.com/AssoEchap/stalkerware-indicators, retrieved 2026-10-30, licence CC-BY 4.0). Only `name`,
  `type`, `packages` and `certificates` were taken; website, C2 and distribution indicators were dropped because the
  app never resolves a host. Provenance lives in the file's `sources` block and is shown in Settings → Database and
  in Licences. A known match is a CRITICAL finding (confidence 0.95 for a package id, 0.90 for a certificate) with an
  Uninstall action; the behavioural heuristic is unchanged and still runs for everything else.
- `AppEntity.certSha1` (Room schema v3, destructive migration of the rebuildable cache) and `AppFacts.certSha1`, so
  renamed builds of a family are caught by their signing certificate.
- **Encrypted export and import.** History → Share opens a dialog: type a passphrase (≥ 8 characters) and the export is
  written as a `.pgenc` container — AES-256-GCM with a 128-bit tag, key from PBKDF2-HMAC-SHA256 (310,000 iterations,
  16-byte random salt), 12-byte random IV, versioned `PGENC` header used as additional authenticated data. Leave the
  passphrase empty for the old plain `.json`. History → Import reads either form, asks for the passphrase when needed,
  shows what the file contains and merges scan runs, change events, permission events and message checks, skipping
  rows that already exist. Apps and current findings are not restored (the next scan rebuilds them).
- **Weekly digest** (`DigestWorker`, 7-day periodic, charging + battery not low): one silent notification on a new
  `digest` channel with counts of new findings, permission grants, installs and icon hiding since the previous digest,
  plus up to three apps worth a look (icon hiders first, then most grants, then findings). Nothing to say → nothing
  posted. Setting "Weekly digest", on by default. Tapping opens History.
- Threat database `2026.10.2` (built 2026-10-30).

### Fixed
- On-install triage on Android 8–11 no longer takes WorkManager's foreground-service path: `setExpedited` is only
  requested on API 31+, where expedited work is a JobScheduler job. Below that it runs as ordinary work — same
  result within seconds, no service, no notification (review item 3).
- Rule evidence recorded at scan time now follows the language chosen in Settings; on API < 33 `Locale.getDefault()`
  inside a WorkManager process could still be the system locale (review item 7).

### Tests
- 85 unit tests (was 69): stalkerware list parses with > 100 packages and > 100 certificates, every entry resolves
  to a public source URL, Cerberus/TheTruthSpy/mSpy ids match, certificate match is case- and colon-insensitive,
  system apps never match, manifest version; crypto round trip, wrong passphrase, tampered body/tag/salt, truncated
  file, unknown version, plain file, empty passphrase and weak iteration count rejected, random salt/IV; export
  parser (history tables, rows with missing fields skipped, foreign/invalid JSON rejected); digest composer (window,
  kinds, review order, cap, empty week).

### Database refresh recipe
`curl` the `ioc.yaml` once; the converter keeps `name`/`type`/`packages`/`certificates`, validates package ids
against `^[A-Za-z_][\w]*(\.[A-Za-z_][\w]*)+$` and certificates against `^[0-9a-f]{40}$`, de-duplicates, and writes
`packages`, `certs` and `sources.echap.retrievedAt`. Then bump `manifest.json` `version`/`builtAt`.

## 1.1.0 — 2026-10-27

Detection and reliability release (versionCode 3). Adds post-install stealth detection grounded in 2025 academic work, and stops the app reporting itself. No new permissions, no network code, no library bumps.

### Added
- **Post-install icon-hiding detection.** An app that showed a launcher icon when installed and later removed it is now flagged CRITICAL (`icon_hidden_after_install`). Hiding the icon via `setComponentEnabledSetting(COMPONENT_ENABLED_STATE_DISABLED)` is the one stealth technique shared by every stalkerware family analysed by Vijay, Saavedra and Hutchings (University of Cambridge, 2025) — present from Cerberus v2.2 (2012) through 2024 releases, and in every TheTruthSpy version studied. A point-in-time scan cannot see it, because the app ships with an icon and hides only after installation.
- **Combination rule `hidden_icon_with_location`** (CRITICAL): no launcher icon *and* location permission actually granted. This is the specific example the same authors give when recommending that devices raise "periodic, non-dismissible alerts if an app exhibits high-risk behaviours post-installation (e.g., hiding its icon while accessing location data)".
- New change-event kind `APP_HID_ICON`, so icon disappearance appears in History alongside permission grants.
- `AppEntity.iconHiddenAfterInstall` / `iconHiddenAt`, and `AppFacts.iconHiddenAfterInstall` for the rule engine. The flag is sticky: restoring the icon later does not clear the fact that the behaviour occurred.

### Fixed
- **PhoneGuard no longer reports itself as harmful.** It is sideloaded and declares a `NotificationListenerService` for smishing checks, so it tripped its own `sideload_notification_listener` rule and appeared as LIKELY_HARMFUL. It stays visible in the app inventory with its real permissions — a security tool that hides itself behaves like the thing it hunts — but its verdict is suppressed.

### Changed
- `new_sideload_with_risk` now also escalates on the two new stealth rules.
- Database version 2 (adds the two stealth columns). The inventory is a rebuildable cache, so the existing destructive migration applies: the first scan after upgrade re-establishes the behavioural baseline.

### Notes
- Considered and rejected: a check for the `isMonitoringTool` manifest flag. Verified against `android.jar` for API 36 — it is not a framework attribute, only a Google Play Console declaration, and is therefore unreadable from an installed APK on-device.

## 1.0.1 — 2026-10-23

Bug-fix release (versionCode 2) from an independent code review. No new permissions, no network code, no library bumps. See `docs/REVIEW-v1.0.1.md`.

### Fixed
- Tracker scan: a class prefix ending exactly on a 256 KB chunk boundary was accepted without checking the next byte (false positive); the scanner now decides only positions whose boundary byte is in the buffer and re-scans the carried tail.
- Tracker scan: split APKs (`ApplicationInfo.splitSourceDirs`) are now scanned together with the base APK; feature splits carry their own `classes*.dex`.
- Tracker scan: a corrupt or vanished APK no longer aborts the scan of the remaining APKs of that app.
- Message check: sentence text without a space after a full stop (`due.Visit`, `Rs.500.Avl`, `जाएगा.update`) was extracted as a URL and could push genuine bank SMS to "Suspicious"; bare domains now need a real lowercase TLD or a path, and host labels exclude Devanagari.
- Message check: brand look-alike needed only two edits on 5–7 letter labels, flagging `doodle.com`, `toggle.com`, `index.com`, `among.us`, `total.com` as look-alikes of Google, FedEx, UMANG, Kotak; short labels now need a single-edit typo (`paytn`, `amazom`, `kotakk` still fire).
- Message check: hosts under `gov.in` / `nic.in` / `ac.in` (NIC-allocated) are never flagged as "brand in non-official host".
- Brand list: `.sbi` recognised as SBI's brand TLD; official group domains added (SBI Life/MF/General, HDFC Securities/Life/ERGO, ICICI Lombard/Pru, Kotak Securities/811, Paytm Money, airtel.com).
- On-install triage (`PackageChangeWorker`) is expedited but had no `getForegroundInfo()`, so on Android 8–11 the work failed every time; it now provides a silent status notification for WorkManager's foreground service.
- Optional notification listener stored a hash and 120-character preview of every incoming chat/SMS notification; it now records only messages that were flagged, as the disclosure screen states (disclosure wording made explicit).
- Scan service: if the system refused foreground promotion the service kept running as a plain started service (RemoteServiceException within 5 s); it now reports the failure and stops.
- Scheduled scan: the first full tracker scan could exceed WorkManager's 10-minute limit and be cancelled whole; the tracker phase now has a 6-minute budget and resumes on the next run (per-app cache), so device checks, triage and findings are always persisted.
- Inventory: `File(ApplicationInfo.sourceDir)` could throw on a null path; now null-safe.
- Findings persistence: retiring the previous "current" set and inserting the new one now happens in one Room transaction.

### Tests
- 55 unit tests (was 47): chunk-boundary false positive, end-of-stream match, classes2.dex + split APK + corrupt APK, non-URL sentence fragments, five genuine bank/telecom SMS, 16 official Indian bank/government hosts, look-alike thresholds.

## 1.0.0 — 2026-10-23

First release (versionCode 1). Local-only: no `INTERNET` permission, no network libraries, no analytics.

### Added
- Onboarding (3 screens): what we check, what we never ask for, point-of-need permissions (notifications, optional Usage access).
- 14 typed device checks (`supported / pass / attention / unavailable / error` with evidence, timestamp, confidence) rendered as five-part finding cards with Settings deep links and "Verify again".
- App inventory cached in Room and diffed; install source via `InstallSourceInfo`; filters, sort, search; app detail with permissions grouped, special access, tracker SDKs, triage verdict, history, open-settings / uninstall actions.
- Explainable sideload-triage rule engine (`scam_rules.json`, 10 rules, EN+HI) behind a `TriageModel` interface.
- Streaming dex tracker scan (48 Exodus-sourced signatures), stalkerware heuristic, signature matcher (empty seed database).
- Permission audit by group with plain-language scope text and "Not used in 30 days" badges (Usage access).
- Permission history: daily snapshot worker plus package-change receiver, change-event timeline.
- Smishing / link checker: share target + paste box, URL heuristics, EN/Hinglish/Hindi lexicon, 1930 / Chakshu info card; optional notification-listener advisory with prominent disclosure.
- Full scan in a `dataSync` foreground service with real progress and cancel; daily scheduled scan; notifications only for new findings.
- History (scans, changes, message checks) with JSON export via SAF.
- Settings: schedule, notifications, theme, dynamic colour, language (System/EN/HI), database info, privacy statement, verify-no-internet, delete all, licences.
- Hindi translation of all user-visible strings.
