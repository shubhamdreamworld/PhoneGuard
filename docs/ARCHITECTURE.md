# PhoneGuard architecture (v1.0)

Single Gradle module `:app`, package root `com.biofield.securitymanager`, organised by layer then feature.
Unidirectional data flow: Room/DataStore → repositories → `StateFlow<UiState>` in one ViewModel per screen → Compose.

```
PhoneGuardApp (Hilt, WorkManager Configuration.Provider, channels, runtime receiver, schedules)
MainActivity (AppCompatActivity for per-app locales; splash; edge-to-edge; theme from DataStore)
│
├── model/            CheckStatus, Severity, HarmCategory, Evidence, FixAction (sealed), CheckResult, HomeStatus
├── data/
│   ├── assets/       BundledModels (kotlinx.serialization), BundledDatabaseLoader (assets/db/*.json, parsed once)
│   ├── db/           Room: apps, app_trackers, permission_state, permission_events, scan_runs, findings,
│   │                 change_events, smishing_checks (+ DAOs, AppDatabase v1, schema exported to app/schemas)
│   ├── prefs/        SettingsRepository (Preferences DataStore)
│   └── repo/         AppInventoryRepository, ScanRepository, FindingsRepository, SmishingRepository,
│                     ExportRepository, FindingMapper, ScanStateHolder
├── engine/           pure Kotlin where possible, unit-tested
│   ├── checks/       DeviceCheck interface, 14 checks, DeviceCheckRegistry, SecurityPatchAge
│   ├── inventory/    InventoryScanner (PackageManager), InstallSourceResolver, CertificateExtractor
│   ├── rules/        AppFacts, TriageModel (interface), ScamRuleEngine, RuleBasedTriageModel, BrandLookalikeDetector
│   ├── dex/          DexStringScanner (streaming byte-trie), TrackerMatcher
│   ├── signatures/   ApkHasher (chunked SHA-256), SignatureMatcher
│   ├── stalkerware/  StalkerwareDetector (list + weighted heuristic)
│   ├── permissions/  PermissionGroups, SnapshotDiffer, UsageStatsReader
│   ├── smishing/     UrlExtractor, UrlHeuristics (+Levenshtein), LexiconMatcher, SmishingAnalyzer
│   └── aggregate/    StatusAggregator (CheckResults → HomeStatus + top three)
├── service/          ScanService (dataSync FGS), SmsNotificationListenerService (opt-in)
├── receiver/         PackageChangeReceiver (runtime-registered → expedited PackageChangeWorker)
├── work/             ScheduledScanWorker, PermissionSnapshotWorker, PackageChangeWorker, WorkScheduler
├── notify/           Notifications (3 channels; critical = high importance, rest silent)
└── ui/               theme, navigation (type-safe routes, 4-destination NavigationBar), components
                      (FindingCard, FindingRow, StatusHero, DatabaseVersionLine, ScanProgressBar, AppIcon, …),
                      onboarding, home, scan, finding, apps (+detail), permissions, history, smishing, settings
```

## Core model

`CheckResult(checkId, status, severity, harm, evidence[], confidence?, timestamp, fixAction?, explanationKey,
packageName?, subject?, detail?)` is the only thing a check may return. Device-level checks never throw: any
`SecurityException` or missing setting becomes `UNAVAILABLE` with the reason as evidence. App-level results carry the
package name so "Verify again" can re-evaluate a single app.

`FixAction` is a sealed class: `OpenSettings(intentAction, pkg?)`, `Uninstall(pkg)`, `OpenAppInfo(pkg)`,
`OpenPlayStore`, `Instructions(key)`. `ui/common/SettingsDeepLinks` turns each into an intent chain with fallbacks
(`ACTION_MANAGE_UNKNOWN_APP_SOURCES` → generic, Play Protect → `ACTION_SECURITY_SETTINGS`, … → `ACTION_SETTINGS`).

`StatusAggregator` is pure: Home status is CRITICAL if any actionable finding is CRITICAL, NEEDS_ATTENTION if any is
LOW/HIGH, GOOD otherwise, UNKNOWN before the first scan. Top three = ATTENTION results ordered by severity, then
confidence (null = 0.5), then recency, then id.

## Scan pipeline (`ScanRepository.runFullScan`)

1. Device checks (`DeviceCheckRegistry.runAll`) + bundled-DB freshness result.
2. Inventory refresh (`AppInventoryRepository.refreshAll`): PackageManager → `AppEntity`, diff against Room → change
   events (installed/removed/updated), permission snapshot diff → `permission_events` + change events. Triage and
   tracker cache columns are preserved for unchanged apps.
3. Per user-app analysis: `TriageModel.triage(AppFacts)` → `app_triage` finding; `SignatureMatcher`; stalkerware
   heuristic. Facts include brand label matching from `brands_in.json`.
4. Tracker scan: `DexStringScanner` streams each root `classes*.dex` zip entry of the base APK **and every split APK**
   (`ApplicationInfo.splitSourceDirs`) in 256 KB chunks, walking a byte trie at every `L[a-z]` position. The last
   (longest pattern) bytes of a chunk are carried into the next one and only positions whose boundary byte is already
   in the buffer are decided, so matches never depend on where a chunk ends. Only apps updated since their last scan
   are re-scanned; the scheduled worker passes a wall-clock budget after which remaining apps are deferred.
5. Persist: previous `current` findings are compared by `checkId|packageName`; new ATTENTION rows become
   `FINDING_NEW` events (and a notification), vanished ones `FINDING_RESOLVED`; `ScanRunEntity` gets counts; history
   is pruned to the retention window.

All of it runs on `Dispatchers.IO` with `ensureActive()` between apps and chunks. Progress is published through the
process-wide `ScanStateHolder` (`Running(step, done, total, label)`) so the foreground notification, Home and the
results screen show the same real numbers. The `ScanService` handles cancel and `onTimeout()`; the scheduled worker
calls the same repository without a service. A `Mutex.tryLock` prevents two concurrent scans.

## Triage model slot

`engine/rules/TriageModel` is the interface (`triage(facts, lang): TriageResult(verdict, fired rules, confidence,
modelId)`). v1.0 binds `RuleBasedTriageModel` in `di/EngineModule`. A LiteRT implementation would consume the same
`AppFacts`, map its rejection band to `TriageVerdict.REVIEW` with its calibrated confidence, and be swapped in by
changing one `@Binds`. The UI already displays confidence and model notes, so no screen changes are needed.

## Bundled data

`assets/db/*.json` are parsed once per process by `BundledDatabaseLoader` (kotlinx.serialization, `ignoreUnknownKeys`).
Rule explanations and permission texts are `LocalizedText(en, hi)` and resolved at render time, so switching language
re-localises them without a rescan. `manifest.json` carries version and build date; age is computed on device and
shown on Home, in Settings and in each scan run. The signature and stalkerware lists are schema-complete but empty
seeds, flagged `seed: true` and labelled as such in the UI.

## Background work

- `WorkScheduler.ensureScheduled()` (Application start, KEEP policy): daily `PermissionSnapshotWorker`, daily
  `ScheduledScanWorker` at the user's hour with `requiresBatteryNotLow`.
- `PackageChangeReceiver` is registered at runtime (`RECEIVER_NOT_EXPORTED`, system broadcasts still delivered) and
  enqueues an expedited `PackageChangeWorker` per package, which refreshes that app, triages it and notifies if needed.
- Workers return `retry()` on a concurrent-scan `IllegalStateException`.

## UI rules applied

Material 3 with dynamic colour; semantic status colours via `LocalStatusColors` always paired with icon + text; red
only for CRITICAL actionable findings; 48 dp minimum targets (`sizeIn`); text in `sp` with ≥ 1.5 line height for
Devanagari; `contentDescription` on every icon button; empty states on every list; progress indicators only for real
work; standard (non-spring) motion on finding surfaces; `values-hi` for all strings; per-app locale via
`AppCompatDelegate.setApplicationLocales` + `localeConfig`.

## Testing

`app/src/test`: JUnit 4 suites load the real JSON assets (`TestAssets`) so the shipped rule set is what is tested —
`ScamRuleEngineTest`, `SmishingTest`, `SecurityPatchAgeTest`, `StatusAggregatorTest`, `SnapshotDifferTest`,
`DexStringScannerTest`, `MiscEngineTest`. Android-bound classes (checks, scanner, service) are kept thin over pure
helpers and are reviewed rather than unit-tested; no device was available for instrumentation.
