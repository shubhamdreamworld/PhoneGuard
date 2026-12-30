# PhoneGuard — Smartphone Security Manager (local-only)

PhoneGuard is an Android security manager for India that **has no `INTERNET` permission**. It checks the phone's
security settings and installed apps for the patterns used by scam and spyware apps, explains every finding in plain
English or Hindi, and never sends anything anywhere. Every piece of state lives in the app's own Room database and
DataStore on the device.

- Package: `com.biofield.securitymanager` · minSdk 26 · targetSdk/compileSdk 36 · v1.2.0 (versionCode 4)
- Stack: Kotlin 2.3, Jetpack Compose (Material 3, dynamic colour, light/dark, edge-to-edge), Hilt, Room, DataStore,
  WorkManager, kotlinx.serialization. Single `:app` module. No network library, no analytics, no crash SDK.
- Release APK: `release/PhoneGuard-v1.2.0.apk` (+ `.sha256`; earlier versions kept alongside), signed with the `SecurityManager` key.

## Features (v1.2)

| Area | What it does |
|---|---|
| **Home** | One honest status (Good / Needs attention / Critical) aggregated from typed check results, the top three actionable findings, last-scan line and "Threat database vX, built DATE, N days old" (amber past 30 days). No numeric score, no fake scan animation. |
| **Device checks** (14) | Screen lock, security-patch age (>90 d attention, >365 d high), Android version, developer options, USB debugging, apps allowed to install unknown apps, storage encryption, third-party accessibility services, third-party device admins, third-party notification listeners, apps allowed to draw overlays, root indicators, Play Protect switch (indirect; `unavailable` when unreadable), lock-screen notification exposure, bundled-database age. Anything unreadable is reported as `unavailable` with the reason, never guessed. |
| **Finding card** | Fixed five-part structure: *What we checked → What we found (evidence, timestamp, confidence) → Why it matters → Fix (deep link to the exact `Settings.ACTION_*` screen with fallbacks, or Uninstall) → Verify again* (re-runs only that check). |
| **Apps** | Inventory cached in Room and diffed: icon, label, version, install source (`InstallSourceInfo` on API 30+), sideloaded flag, install/update dates, targetSdk, debuggable, signer SHA-256, declared special-access components. Search, filters (flagged, sideloaded, special access, sensitive permissions, installed this week), sort (name, date, risk), system-app toggle. |
| **Sideload triage** | Explainable rule engine over `scam_rules.json` behind a `TriageModel` interface (LiteRT slot documented for a future release): sideloaded + SMS, + notification listener, + accessibility, + overlay, + device admin; Indian bank/government/courier/KYC/e-challan look-alike label while not from a store; generic lure words; targetSdk < 26; debuggable; recently sideloaded with any other hit. Verdicts: Likely harmful / Suspicious / Review / No red flags, with EN+HI explanations per rule. |
| **Tracker SDKs** | Streams every `classes*.dex` entry of the APK in 256 KB chunks (never loads the APK) and matches class-name prefixes from a 48-entry Exodus-sourced list. Re-scans only after an app update. |
| **Stalkerware** | Known-list match first: 613 package names and 472 signing-certificate SHA-1 fingerprints across 149 stalkerware families from the Echap indicator list (CC-BY 4.0, see below); a match is CRITICAL with an Uninstall action. Then the transparent weighted heuristic (hidden icon, device admin, accessibility, notification access, location/SMS/call-log/microphone, not from a store) with a dedicated safety text. System apps are never matched or scored. |
| **Permission audit** | Per group (Camera, Microphone, Location, Contacts, SMS, Phone, Files, Nearby, Calendar, Body sensors): plain-language scope sentence (EN/HI), apps granted, "Not used in 30 days" badge when Usage access is granted, one tap to the app's system settings. |
| **Permission history** | Daily `PermissionSnapshotWorker` plus runtime `PackageChangeReceiver` → expedited worker; diffs into `permission_events` and a `change_events` timeline (installs, removals, updates, grants, revokes, new/resolved findings, DB version). |
| **Message / link check** | `ACTION_SEND` share target and paste box. Extracts URLs; heuristics: IP-literal host, punycode, brand look-alike (Levenshtein ≤ 2 on the registrable label), brand keyword in a non-official host, shorteners, suspicious TLDs, `.apk` links, `@` in URL, odd ports; lexicon in English, Hinglish and Devanagari (KYC, block, OTP, lottery, reward points, e-challan, digital arrest…); "do not share" wording lowers the score. Verdict: Likely scam / Suspicious / No red flags with reasons, plus a 1930 / Chakshu / cybercrime.gov.in info card. Only a hash and a 120-character preview are stored. |
| **Optional notification listener** | Off by default. A disclosure screen explains exactly what it does before the user is sent to the system toggle. Runs the same checker on SMS/chat-app notifications and posts an advisory. |
| **Full scan** | `ScanService` (`dataSync` foreground service, real progress notification with Cancel, `onTimeout` handled) or the daily `ScheduledScanWorker`. Results persisted as `scan_runs` + `findings`; a notification is posted only when a new attention/critical finding appears (critical on a high-importance channel, everything else silent). |
| **History** | Tabs: Scans (with DB version used), Changes timeline, Message checks. Export everything as JSON via `ACTION_CREATE_DOCUMENT`, encrypted with a passphrase by default once you type one (AES-256-GCM, PBKDF2-HMAC-SHA256 with 310,000 iterations, random salt and IV, versioned `PGENC` header) or as plain JSON. Import restores scan runs, the change timeline, permission events and message checks from either form after a preview; existing rows are skipped. Retention configurable (default 180 days). |
| **Weekly digest** | Roadmap R1: one silent notification a week (while charging, battery not low) summarising new findings, permission grants, installs and icon hiding since the last digest, with up to three apps "worth a look". Nothing happened → no notification. On by default, toggle in Settings. |
| **Settings** | Scheduled scan toggle + hour, notifications, weekly digest, theme, dynamic colour, language (System / English / हिन्दी via per-app locales), database info with indicator provenance, privacy statement, "verify no internet permission" (opens system app-info), delete all local data, licences, 1930 shortcut. |

## Permissions and why

| Permission | Why |
|---|---|
| `QUERY_ALL_PACKAGES` | Core purpose: evaluate every installed package, including unknown sideloaded ones, so `<queries>` filtering cannot work. Processed on-device only. See Play declaration notes below. |
| `POST_NOTIFICATIONS` | Scan progress, new-finding alerts, optional message advisories. Requested at point of need. |
| `FOREGROUND_SERVICE`, `FOREGROUND_SERVICE_DATA_SYNC` | The user-initiated full scan runs as a typed `dataSync` foreground service with cancel. |
| `PACKAGE_USAGE_STATS` | Optional "Not used in 30 days" badges. Granted by the user in Settings → Usage access; the app works without it. |
| `WAKE_LOCK`, `RECEIVE_BOOT_COMPLETED` | Merged from AndroidX WorkManager so the daily scan and snapshot jobs survive a reboot. Not declared by the app itself. |
| **Absent by design** | `INTERNET` (explicitly `tools:node="remove"`), `ACCESS_NETWORK_STATE`, `READ_SMS`, `RECEIVE_SMS`, `BIND_ACCESSIBILITY_SERVICE`, `BIND_DEVICE_ADMIN`, `MANAGE_EXTERNAL_STORAGE`. |

The optional `SmsNotificationListenerService` is declared with `BIND_NOTIFICATION_LISTENER_SERVICE` on the service (not a
`uses-permission`) and does nothing until the user opts in through the disclosure screen and the system toggle.

## Privacy statement

PhoneGuard has no `INTERNET` permission, which Android enforces at the kernel level: the process cannot open a socket.
Verify it yourself: `aapt2 dump permissions PhoneGuard-v1.0.1.apk` or the system app-info page.

- **Read:** installed-app metadata (label, version, permissions, install source, signing certificate), class names
  inside APK files (tracker detection), device security settings, text you paste or share for the message check,
  message-app notifications only if you opt in, app usage times only if you grant Usage access.
- **Stored:** in the app's private Room database and DataStore; excluded from Android backup (`allowBackup=false`).
  Message checks store a SHA-256 hash and a 120-character preview, never the full text.
- **Never:** asks for OTPs, PINs, card numbers or bank logins; requests Device Admin or Accessibility; reads SMS; uses
  analytics, ads or crash reporting; uninstalls anything automatically.
- **Control:** export everything as JSON (History) or delete everything (Settings) at any time.

## Google Play declaration notes (QUERY_ALL_PACKAGES)

Suggested justification text for the Permissions Declaration Form:

> PhoneGuard is an antivirus / device-security app. Its core user-facing feature is evaluating every installed
> application — including sideloaded packages that cannot be known in advance — for scam permission patterns, embedded
> tracker SDKs and stalkerware traits, and auditing which apps hold sensitive permissions. Because the set of packages
> to inspect is unknown, `<queries>` filtering cannot work. The inventory is processed entirely on the device; the app
> declares no INTERNET permission, so the installed-app list cannot leave the device.

A short demo video should show: Home → Scan now → Apps list with install-source badges → an app detail with the
scam-pattern verdict → a permission group screen. The Data Safety form can declare "No data collected or shared".
If the notification listener is kept in the Play build, it needs the prominent-disclosure text from
`ListenerDisclosureScreen` quoted in the listing.

## Bundled database (`app/src/main/assets/db/`)

| File | Content | Status |
|---|---|---|
| `manifest.json` | version `2026.10.2`, built 2026-10-30, file list | — |
| `signatures.json` | APK SHA-256 / package+cert-SHA-256 signatures | **Empty seed.** No public list publishes these in a form the matcher uses; every future entry must carry a public `source`. |
| `trackers.json` | 48 tracker SDK class-prefix signatures | Each with an Exodus Privacy source URL |
| `scam_rules.json` | 10 explainable triage rules, EN+HI | — |
| `brands_in.json` | 42 Indian bank/UPI/government/courier/telecom brands: keywords, official packages, domains | — |
| `stalkerware.json` | 613 package names + 472 signing-certificate SHA-1 fingerprints (149 families, `type` stalkerware), provenance block, heuristic weights | Converted from [AssoEchap/stalkerware-indicators](https://github.com/AssoEchap/stalkerware-indicators) `ioc.yaml` (retrieved 2026-10-30), licence **CC-BY 4.0**; attribution shown in Settings → Database and Licences. Website/C2 indicators deliberately omitted (no network use). The upstream README warns the list is incomplete. |
| `smishing_lexicon.json` | ~130 lure terms (en, hi-Latn, hi) with weights and categories, safe hints | — |
| `url_heuristics.json` | weights, thresholds, 24 shorteners, 40 suspicious TLDs, multi-part TLDs | — |
| `permission_explanations.json` | 10 permission groups + 6 special-access types, EN+HI | — |

The UI labels the signature list as "seed database" and shows the database version and age on Home, in Settings and
in every scan run. Freshness depends on app updates by design. To refresh the stalkerware list for a release: download
`ioc.yaml` from the Echap repository once, run the converter (a 60-line Python script that keeps only `name`, `type`,
`packages` and `certificates`; see `CHANGELOG.md` 1.2.0), update `sources.echap.retrievedAt` and the manifest version.

## Build

Requirements: JDK 17 at `C:\Program Files\Microsoft\jdk-17.0.20.8-hotspot`, Android SDK at `E:\Android\Sdk`
(`local.properties`), Gradle 8.14.3 wrapper, AGP 8.13.1, Kotlin 2.3.20 (pinned in `gradle/libs.versions.toml`).

```bash
cd "E:/New folder/smartphone-security-manager"
export JAVA_HOME="C:/Program Files/Microsoft/jdk-17.0.20.8-hotspot"
./gradlew clean assembleDebug testDebugUnitTest lintDebug assembleRelease --console=plain
```

Release signing reads `keystore.properties` (git-ignored) → `keystore/release.jks`, alias `SecurityManager`.
Verify the shipped APK:

```bash
E:/Android/Sdk/build-tools/36.0.0/apksigner.bat verify --print-certs release/PhoneGuard-v1.2.0.apk
sha256sum -c release/PhoneGuard-v1.2.0.apk.sha256
```

Unit tests (85, JUnit 4, `app/src/test`) cover the rule engine (every rule fires / does not fire), URL heuristics and
look-alike matching, lexicon scoring, snapshot diffing, security-patch age, status aggregation, the streaming dex
scanner (including chunk boundaries), install-source mapping, asset integrity, the stalkerware list (parses, > 100
entries, Cerberus/TheTruthSpy/mSpy package ids and certificate fingerprints match, system apps never match), the
encrypted export container (round trip, wrong passphrase, tampered body/tag/header, truncation, unknown version),
the export parser and the weekly-digest composer.

## Known limitations

- No device or emulator was available during development; verification is by compilation, 85 unit tests, lint and
  code review. OEM quirks (e.g. AppOps readability for other packages, Play Protect setting keys) fall back to
  `unavailable` rather than crashing, but have not been exercised on hardware.
- The APK-hash signature list ships empty (seed). Detection comes from the rule engine, device checks, tracker list
  and the Echap stalkerware list; there is no machine-learning model. The stalkerware list is incomplete by its
  maintainers' own warning: no match never means no stalkerware, which is why the heuristic stays on.
- Rule evidence lines are rendered in the language chosen in Settings at scan time (falling back to the system
  locale); explanations are re-resolved live.
- Import restores history tables only; the app inventory and current findings describe the phone as it is now and are
  rebuilt by the next scan. A forgotten export passphrase cannot be recovered (no key escrow, by design).
- The scheduled (background) scan gives the tracker phase a 6-minute budget so the run always finishes inside
  WorkManager's 10-minute limit; apps not yet scanned for trackers are picked up by the next scan (incremental cache).
- Deep links use documented `Settings.ACTION_*` intents with fallbacks; Play Protect has no public intent, so the
  Google Play services settings action is tried first and the security settings screen second.

## Still needs a phone (v1.2.0)

Resolved by code in this release: review items 3 (expedited work is now only requested on API 31+, so the API 26–30
foreground-service path is never taken) and 7 (scan-time language follows the in-app choice, not `Locale.getDefault()`).
What remains can only be observed on hardware:

1. AppOps readability for other packages on OEM builds (`UnknownSourcesCheck`, `OverlayAppsCheck`) — expected to show `unavailable`, not crash.
2. Play Protect hidden settings keys on current GMS builds — expected `unavailable` and the Security settings fallback.
3. `onTimeout` handlers of the `dataSync` foreground service on API 34/35 (needs a 6-hour run).
4. Notification-listener rebind after an app update on MIUI-class OEMs.
5. Scheduled-worker timing with 400+ apps on a slow phone (6-minute tracker budget assumes the earlier phases finish in ~4 min).
6. Real `split_config.*.apk` layouts and APKs > 1 GB for the streaming tracker scan.
7. Status-bar icon contrast when Dark theme is forced over a Light system (cosmetic).
8. New in 1.2.0: the weekly digest firing under WorkManager's charging + battery constraints after seven days; the SAF
   export/import round trip with a real document provider; a known stalkerware sample (or a test APK renamed to a
   listed package id, e.g. `com.lsdroid.cerberus`) producing the CRITICAL finding with the Echap source line.

## Licence

Meera Ventures' own code is under the MIT License (see LICENSE). Libraries it uses keep their own licences. `stalkerware.json` is from AssoEchap/stalkerware-indicators, CC-BY 4.0.
