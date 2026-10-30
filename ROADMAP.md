# Guard India's Android Users Where Play Protect Falls Short

**Product and engineering roadmap for a new Android Smartphone Security Manager — compiled 2026-10-23 from the research notes in `research_notes/Three Android app roadmaps/` (security_academic.md, security_market.md, ui_ux_design.md, performance_engineering.md, external_gpt_roadmaps_review.md). Every quantitative claim carries an inline source; claims the notes could not source are omitted or listed as open questions in Section 11.**

**Revision note (local-only constraint).** The product owner has set a hard constraint for v1: all data stays in the app's local database (Room / DataStore / app-private files). No backend, no cloud database, no cloud hash-reputation lookups, no VirusTotal or Koodous calls, no analytics SDKs, no remote config, and **no `INTERNET` permission**. Signature, tracker, scam-rule and smishing databases ship bundled in the APK and refresh only through app updates; the on-device LiteRT triage model with classification-with-rejection is the only path for unknown APKs; Play Integrity and every other feature that needs Google or vendor servers moves to an optional tier that ships only if the owner lifts the rule. Zero network access, verifiable by the absence of the `INTERNET` permission, is the headline privacy differentiator.

**Incorporated from external roadmap review.** From `external_gpt_roadmaps_review.md` (section "Smartphone Security Manager") this revision adopts: a typed check-result model (`supported / pass / attention / unavailable / error` with evidence, timestamp and confidence); the finding-card structure "What we checked → What we found → Why it matters → Fix → Verify again" with Android Settings deep links; Home as one status summary plus the top three actionable findings with no fake scan animations or fabricated percentages; local scan history with a "what changed" timeline and optional encrypted export; the scam-resistant rule that the app never asks for OTPs, bank credentials or broad Accessibility privileges; written abuse cases; OWASP MASVS/MASTG as the security test checklist with an external assessment before launch; and the metrics ≥80% of users explain a warning correctly, ≥70% complete a fix unaided, high-severity false-positive rate <5%, p95 time-to-first-meaningful-screen <2 s. Its "must not claim to be an antivirus" advice is not adopted: a declared antivirus purpose is what Play permits for QUERY_ALL_PACKAGES, and on-device scanning is feasible.

---

## 1. Executive summary

A new Android security manager should not be another antivirus. Independent labs show malware detection is commoditised: nine of ten products in AV-Comparatives' 2025 review scored at or above 99.5% with 0–10 false positives, and Google Play Protect itself reached 98.8% ([AV-Comparatives](https://www.av-comparatives.org/tests/mobile-security-review-2025/)). Where Play Protect and most incumbents fail is precisely where the research points a new entrant: Play Protect detected only **53% of stalkerware** in the EFF/AV-Comparatives 2025 test versus Malwarebytes' 100% ([EFF](https://www.eff.org/deeplinks/2025/11/eff-teams-av-comparatives-test-android-stalkerware-detection-major-antivirus-apps)); Google Play's self-declared Data Safety labels diverge from app behaviour at scale (56.1% of location disclosures inconsistent in one static study; ~80% "false or misleading" in Mozilla's top-40 audit) ([IJACSA](https://thesai.org/Downloads/Volume17No5/Paper_17-An_Empirical_Analysis_of_Google_Play_Data_Safety_Disclosures.pdf); [The Hacker News](https://thehackernews.com/2023/02/majority-of-android-apps-on-google-play.html?m=1)); users grant 84% of runtime permission requests, only 6.1% understand what a permission group covers, and they revoke in bursts from rarely used apps because awareness of current permission state is low ([SOUPS 2017](https://usenix.org/conference/soups2017/technical-sessions/presentation/bonne); [USENIX Security 2021](https://www.usenix.org/conference/usenixsecurity21/presentation/shen-bingyu); [SOUPS 2024](https://www.usenix.org/conference/soups2024/presentation/prange)). And in India, where Android runs ~96% of smartphones and Pixel is under 1%, Google's Gemini-Nano scam detection reaches almost nobody while WhatsApp-distributed fake bank/KYC/RTO APKs steal OTPs at scale and "digital arrest" scams cost ₹1,935 crore in 2024 alone ([TechCrunch](https://techcrunch.com/2025/11/20/google-steps-up-ai-scam-protection-in-india-but-gaps-remain); [Scroll](https://scroll.in/latest/1080247/over-38-lakh-cyber-fraud-complaints-since-2021-most-from-up-maharashtra-centre)).

**What the app should be.** A privacy-first, India-aware, **fully offline** security manager. Its headline promise is one no competitor in the market matrix makes: the app has no `INTERNET` permission, so nothing — not the installed-app list, not shared messages, not scan results — can leave the phone, and any user can verify that in the system permission screen. On that foundation it delivers (1) an evidence-based per-app privacy audit that cross-checks a bundled snapshot of Data Safety labels against requested permissions and embedded tracker SDKs; (2) a local permission history with plain-language explanations and nudges delivered at opportune moments rather than at install; (3) stalkerware/dual-use app detection; and (4) a scam layer for the mass-market Android base: pre-install triage of sideloaded bank/government look-alike APKs and fully on-device smishing detection in English and Hinglish, with one-tap reporting to India's 1930 helpline and Chakshu. Known-malware detection is delivered by a bundled offline signature engine (Hypatia proves this fits in under 120 MB RAM and under 1,000 SLOC ([F-Droid Hypatia](https://f-droid.org/en/packages/us.spotco.malwarescanner/))) and unknown APKs are triaged by a small on-device LiteRT model that says "needs review" rather than guessing. The honest cost of local-only is signature freshness: the threat database is only as new as the last app update, so the UI always shows the database version and age, and release cadence becomes a security control.

**How it should be built.** Kotlin + Jetpack Compose (BOM ≥ 2025.12), MVI, Hilt, Room with FTS4, Proto DataStore, WorkManager for scans, a typed `dataSync` foreground service only for user-initiated scans, LiteRT for the triage model (trained offline under TESSERACT constraints, shipped as a bundled asset, retrained on a drift schedule), Baseline + Startup Profiles, R8 full mode, and 16 KB page-size readiness. Compose now matches Views on scroll jank (0.21% both) and its remaining 13% TTFD startup gap is recoverable with profiles ([Hero benchmarks](https://developer.android.com/develop/ui/compose/performance/herobenchmark); [Baseline Profiles](https://developer.android.com/topic/performance/baselineprofiles/overview)). Performance budgets are tied to Play vitals: user-perceived crash well under 1.09%, ANR well under 0.47%, zero background network, and no partial wake lock over one hour ([Android vitals](https://developer.android.com/topic/performance/vitals); [Play Console Help](https://support.google.com/googleplay/android-developer/answer/9844486?hl=en-GB)).

**How it should be designed.** Material 3 with Expressive containment and larger primary actions, but standard (not spring) motion on warnings; a 4-destination visible NavigationBar (Home · Apps · History · Settings); Home is one status summary plus the top three actionable findings — no unexplained giant score, no fake scan animation; every finding is a card structured "What we checked → What we found → Why it matters → Fix → Verify again" with a Settings deep link; polymorphic critical warnings that resist habituation; red reserved for actionable critical findings; 48 dp targets, 200% non-linear font scaling, TalkBack passes; Noto Sans UI cuts with 15–16 sp Indic body text and ≥1.5 line-height; dense rather than minimal layouts for Next Billion Users.

**Phasing.** MVP (v0.1–0.9): inventory, typed check results and finding cards, bundled signature scan, on-device ML triage with rejection, sideload APK triage, static permission audit, OS-settings guidance, local scan history, database-version display, consent foundations. v1.0: permission history + nudges, tracker SDK detection with bundled Data Safety snapshot cross-check, on-device smishing check, stalkerware detection, polymorphic alerts, Chakshu/1930 reporting, encrypted export, lab certification submission. v1.x (still local-only): Wi-Fi open/WEP audit, app lock, six Indic languages, bundled authorised-lender list, permission-use anomaly detection. **Optional network-enabled tier (only if the owner lifts the local-only rule):** Play Integrity verdicts, live Data Safety label fetch, cloud hash reputation, VpnService tracker firewall and observed-behaviour label verification, over-the-air signature deltas.

**Compliance posture.** QUERY_ALL_PACKAGES is explicitly permitted for antivirus but needs a declaration form and demo video; AccessibilityService is avoided entirely (antivirus is named as not qualifying, and autonomous actions are banned from 28 Jan 2026) ([Play Help 10158779](https://support.google.com/googleplay/android-developer/answer/10158779?hl=en); [Play policy preview](https://support.google.com/googleplay/android-developer/answer/16585319)). The app is a Data Fiduciary under India's DPDP Act even though no data is transmitted; core rules take effect ~May 2027, so an itemised notice and local export/delete are designed in from v0.1 ([Mondaq](https://www.mondaq.com/india/data-protection/1708164/digital-personal-data-protection-rules-2025-notified)).

---

## 2. Research foundations — what the literature and market data say

### 2.1 Detection accuracy is inflated; concept drift is the real enemy

The headline numbers of academic Android malware classifiers are not what a product can expect in the field. Drebin, the NDSS 2014 static linear-SVM detector, reported detecting 94% of malware with few false alarms on 123,453 apps and 5,560 malware samples, and ran on the phone itself ([NDSS 2014](https://www.ndss-symposium.org/ndss2014/ndss-2014-programme/drebin-effective-and-explainable-detection-android-malware-your-pocket/)). TESSERACT (USENIX Security 2019, extended 2025 to 259,230 samples over five years) showed that spatial bias (unrealistic malware ratios) and temporal bias (training on future knowledge) inflate reported F1 ≈ 0.99 results ([USENIX Security 2019](https://usenix.org/conference/usenixsecurity19/presentation/pendlebury); [arXiv 2402.01359](https://arxiv.org/abs/2402.01359)). Under time-aware evaluation, **Drebin and DeepDrebin fall from 0.85/0.84 F1 (10-fold CV) to 0.50/0.49 AUT(F1, 48 months)** — a ~0.35 drop — and performance "can decrease up to 50%" in practice ([ar5iv 2402.01359](https://ar5iv.labs.arxiv.org/html/2402.01359)). The realistic in-the-wild malware share is estimated at ~10% (monthly 8–12%), far below the 50/50 splits common in papers ([ar5iv 2402.01359](https://ar5iv.labs.arxiv.org/html/2402.01359)).

Newer evaluations confirm the pattern. On the Troid dataset (2019–2023), incremental year-by-year evaluation drove GB+TF-IDF F1 from 0.60 to 0.49; dynamic features drift more than static ones, and algorithm choice matters less than feature type and data source ([arXiv 2507.22772](https://arxiv.org/html/2507.22772v1)). LAMDA (ICLR 2026), a ~1 million-sample, 12-year benchmark, opens with a 2017-trained model whose F1 fell to 26% on later data ([ICLR 2026 slides](https://iclr.cc/media/iclr-2026/Slides/10011850_e9IemFB.pdf)). Labelless adaptation is not a free lunch: DroidEvolver's pseudo-labelling "poisons itself" once experimental bias is removed ([UCL Discovery](https://discovery.ucl.ac.uk/id/eprint/10139216/1/Cavallaro_Investigating%20Labelless%20Drift%20Adaptation%20for%20Malware%20Detection.pdf)).

The mitigations have known costs. Monthly full retraining needs 201,490 labels over 48 months; active learning at a 25%/month budget needs 50,355 labels for DeepDrebin AUT 0.793, while 1%/5%/10% budgets (1,993/10,052/20,127 labels) yield 0.651/0.713/0.753. Classification with rejection (Transcendent) quarantines 10,891–19,695 samples after ratio tuning and reaches AUT(24m) of 0.717–0.804 ([ar5iv 2402.01359](https://ar5iv.labs.arxiv.org/html/2402.01359)). Labelling is the dominant cost: an average company can manually label about 80 objects per day ([ar5iv 2402.01359](https://ar5iv.labs.arxiv.org/html/2402.01359)). Inference, by contrast, is solved: MicroNet-SE runs a 1.26 MB TensorFlow Lite model in 1.85–2.16 ms on real phones at ~99% accuracy on CICMalDroid 2020 ([citedrive / DOI 10.3390/info17070643](https://www.citedrive.com/en/discovery/a-lightweight-framework-for-android-malware-detection-via-sdae-based-multi-view-static-feature-fusion/)), and an MDPI CNN hits 98.07% at 5.2% CPU, <150 ms and <50 MB memory in a TFLite app ([MDPI](https://www.mdpi.com/1999-5903/17/12/532/htm)).

**Implication under the local-only rule:** bundled signatures handle known threats; the on-device model with rejection is the *only* path for unknowns, so its "needs review" state is a first-class UX outcome, not a fallback; model and signature freshness are governed entirely by app-update cadence, so the drift schedule must be tied to the release calendar; and the labelling pipeline lives on the development side, fed by public datasets and lab samples rather than field telemetry.

### 2.2 Commercial calibration and the stalkerware gap

AV-TEST's July–December 2025 endurance test (>18,000 malware samples, ~11,000 clean apps) saw six products at 100%, every product at ≥99.6%, Play Protect at 99.6–99.7%, and full marks for battery/performance across the board ([AV-TEST](https://www.av-test.org/en/news/endurance-test-security-apps-for-4-billion-android-devices/)). AV-Comparatives 2025 (3,322 malicious APKs, 500 clean apps, Android 15) ranged from Bitdefender 100%/0 FP to Google Play Protect 98.8%/10 FP, with Google narrowly missing certification because of a cloud-request bug; certification requires ≥99% protection, ≤10 FPs and battery drain <8% ([AV-Comparatives](https://www.av-comparatives.org/tests/mobile-security-review-2025/)). Those protection rates rest on cloud lookups of samples collected in the weeks before the test; an offline product cannot match them on zero-day samples and must be honest about it.

The one place the field splits wide open is stalkerware: in the EFF/AV-Comparatives test of 17 stalkerware products, Malwarebytes caught 100%, ESET/Bitdefender/McAfee/Kaspersky missed one each, Trend Micro caught 59%, and **Google Play Protect 53%**; some stalkerware even ships instructions for disabling Play Protect ([EFF](https://www.eff.org/deeplinks/2025/11/eff-teams-av-comparatives-test-android-stalkerware-detection-major-antivirus-apps)). Kaspersky Premium is the only mainstream product in the 2025 review listing stalkerware protection ([AV-Comparatives](https://www.av-comparatives.org/tests/mobile-security-review-2025/)). India ranks #3 globally for stalkerware with 2,370 affected devices in 2024–early 2025 and the highest tech-enabled abuse burden in APAC ([IT Voice](https://www.itvoice.in/kaspersky-over-2300-indian-devices-hit-by-stalkerware-as-india-reports-highest-digital-abuse-burden-in-apac); [Securelist](https://securelist.com/stateofstalkerware2023/112135)). Stalkerware families change slowly relative to banker trojans, which makes them a good fit for a bundled signature + heuristic approach.

### 2.3 Usable security: habituation, framing, comprehension

Only 17% of users paid attention to install-time permissions and 3% fully understood them (SOUPS 2012) ([Berkeley BLUES](https://blues.cs.berkeley.edu/?p=85)); 84% of runtime permission requests are accepted, driven by whether the user expected the app to need it ([SOUPS 2017](https://usenix.org/conference/soups2017/technical-sessions/presentation/bonne)); only 6.1% can infer permission-group scope from system text, which is "far from sufficient" ([USENIX Security 2021](https://www.usenix.org/conference/usenixsecurity21/presentation/shen-bingyu)); and rationale clarity does not significantly change decisions while context clarity and permission type do ([Glasgow eprints](https://eprints.gla.ac.uk/234950)).

Habituation is neurological and fast: fMRI shows a sharp drop in visual-processing activity after the **second** exposure to a warning, and polymorphic warnings that vary appearance are "substantially more resistant to habituation" ([BYU ScholarsArchive](https://scholarsarchive.byu.edu/facpub/9306)); a five-day longitudinal study found attention dropping dramatically through the workweek while polymorphic warnings held ([BYU ScholarsArchive](https://scholarsarchive.byu.edu/facpub/9293)); a three-week field experiment on mobile permission warnings found adherence stayed high for polymorphic variants ([MISQ](https://aisel.aisnet.org/misq/vol42/iss2/3)). Habituation to frequent non-security notifications generalises to one-time security warnings, more strongly when they look alike ([SOUPS 2019](https://usenix.org/conference/soups2019/presentation/vance)).

What helps: users paid more attention to positive **safety** information than negative risk information ([Campus Technology](https://campustechnology.com/articles/2014/10/30/for-mobile-users-positive-safety-messages-more-effective-than-security-warnings.aspx)); a multi-level warning system with visual indicators linked to detail made app selection more risk-averse in a 60-participant field study ([Emerald DOI 10.1108/ICS-11-2020-0182](https://emerald.com/insight/content/doi/10.1108/ICS-11-2020-0182/full/html)); segmenting risk into personal privacy, device stability and monetary loss independently shifts choices ([CERIAS poster](https://www.cerias.purdue.edu/assets/symposium/2016-posters/CB1-B18.pdf)); and raw transparency data discourages use unless paired with control (227-participant in-the-wild study) ([LMU PDF](https://www.medien.ifi.lmu.de/pubdb/publications/pub/bemmann2022mobilehci/bemmann2022mobilehci.pdf)). A 132-participant field study logging actual permission states found users revoke several permissions in short bursts, mostly from rarely used apps, and called for "opportune moments" for proactive privacy control ([SOUPS 2024](https://www.usenix.org/conference/soups2024/presentation/prange)); the PermWatch tool from that work "revealed low user awareness of current permission states" ([SOUPS 2025 poster](https://www.usenix.org/system/files/soups2025_poster26_abstract-winterhalter-permwatch.pdf)).

### 2.4 Privacy auditing: trackers, traffic, and wrong labels

Exodus Privacy's namespace/regex signatures found trackers in >75% of ~300 Play apps but detect only previously identified libraries ([Research Live](https://www.research-live.com/article/news/majority-of-android-apps-have-hidden-trackers/id/5031202); [arXiv 2607.02627](https://arxiv.org/pdf/2607.02627)). Lumen's VpnService-based on-device traffic analysis identified 2,121 advertising/tracking services, 233 absent from popular blocklists ([NDSS 2018 PDF](https://people.cs.umass.edu/~phillipa/papers/ndss18.pdf)) — a technique that needs network sockets and is therefore outside the local-only tier. ReCon's PII-leak ML self-reported 98.2% but an independent re-run measured 71.13% precision / 85.18% recall ([arXiv 2112.12346](https://arxiv.org/pdf/2112.12346)).

Data Safety labels are self-declared and often wrong: a 6,051-app PoPETs 2026 study found conflicts between labels and privacy policies ([PoPETs 2026](https://petsymposium.org/popets/2026/popets-2026-0117.php)); 56.1% of location disclosures were inconsistent with APK indicators in a 41-game study ([IJACSA](https://thesai.org/Downloads/Volume17No5/Paper_17-An_Empirical_Analysis_of_Google_Play_Data_Safety_Disclosures.pdf)); Mozilla found ~80% of the top 40 apps' labels false or misleading ([The Hacker News](https://thehackernews.com/2023/02/majority-of-android-apps-on-google-play.html?m=1)). Yet a 190-participant study found users rate Data Safety the most intuitive channel while the permission manifest best raises concern ([arXiv 2511.13576](https://arxiv.org/pdf/2511.13576)). No OS feature cross-checks labels against behaviour. Offline, the cross-check is possible for apps whose label is in a bundled snapshot; static evidence (permissions + tracker SDKs) is available for every app.

### 2.5 India threat landscape

The dominant vector is social engineering plus sideloaded APKs. FatBoyPanel comprised ~900 banker-trojan samples masquerading as bank/government apps, spread via WhatsApp, exposing ~50,000 users ([Infosecurity Magazine](https://www.infosecurity-magazine.com/news/mobile-malware-indian-banks/)). Fake bank apps use "update your PAN or your account will be blocked" urgency ([The Hacker News](https://thehackernews.com/2023/11/malicious-apps-disguised-as-banks-and.html)); RTO/e-challan lures shifted from SMS to WhatsApp and exfiltrate SMS/contacts to Telegram bots ([Cyble](https://cyble.com/blog/regional-transport-office-phishing-scam-targets-android-users-in-india/)). Digital-arrest complaints rose from 39,925 (2022) to 1,23,672 (2024) with losses from ₹91 crore to ₹1,935 crore ([Scroll](https://scroll.in/latest/1080247/over-38-lakh-cyber-fraud-complaints-since-2021-most-from-up-maharashtra-centre)); RBI recorded ₹14.57 billion in digital-payment fraud in FY2023-24 ([MegRB digest](https://megrb.bank.in/public/assets/docs/Cybersecurity%20Digest%20[Vol%20I%20issue%206].pdf)); one in five UPI users report being hit by fraud since 2022 ([Business Standard](https://www.business-standard.com/finance/news/upi-transaction-fraud-india-survey-one-in-five-users-hit-localcircles-125062601141_1.html)).

Google's response: the India Play Protect pilot auto-blocks internet-sideloaded apps declaring RECEIVE_SMS, READ_SMS, notification-listener or Accessibility — >95% of analysed fraud-malware installs came from internet sideloading ([9to5Google](https://9to5google.com/2024/10/03/google-blocking-sideloaded-apps-india/)) — and blocked >115 million install attempts in India in 2025 ([TechCrunch](https://techcrunch.com/2025/11/20/google-steps-up-ai-scam-protection-in-india-but-gaps-remain)). But the block offers no explanation or appeal ([Reclaim The Net](https://reclaimthenet.org/sideloading-under-fire-googles-new-move-to-block-apps-raises-eyebrows)), Gemini-Nano call-scam detection is Pixel 9+ only (Hindi + English), and Google Messages scam detection reached India in Sept 2026 without Hindi ([TechCrunch](https://techcrunch.com/2025/11/20/google-steps-up-ai-scam-protection-in-india-but-gaps-remain); [Android Authority](https://androidauthority.com/pixel-scam-detection-google-messages-global-3711361)). Smishing classifiers reach ~97.9–98.5% on the public Mishra–Soni dataset (5,971 SMS, 638 smishing), with URLs the most predictive feature — but the data is English-only ([Mendeley Data](https://data.mendeley.com/datasets/f45bkkt8pr/1); [GWU](https://scholarspace.library.gwu.edu/concern/gw_etds/9880vr75m); [IJS](https://www.ijs.uobaghdad.edu.iq/index.php/eijs/article/view/8119)). The scam-permission pattern (sideload + SMS/notification/accessibility/overlay) is rule-based and needs no network, which makes it the best-fit India feature for a local-only app.

### 2.6 Key quantitative findings at a glance

| Finding | Number | Source |
|---|---|---|
| Drebin time-aware decay | F1 0.85 → AUT 0.50 over 48 months | [ar5iv 2402.01359](https://ar5iv.labs.arxiv.org/html/2402.01359) |
| Active learning cost for AUT 0.793 | 50,355 labels (25%/month) | [ar5iv 2402.01359](https://ar5iv.labs.arxiv.org/html/2402.01359) |
| Manual labelling throughput | ~80 objects/day | [ar5iv 2402.01359](https://ar5iv.labs.arxiv.org/html/2402.01359) |
| On-device inference | 1.26 MB model, 1.85–2.16 ms | [citedrive](https://www.citedrive.com/en/discovery/a-lightweight-framework-for-android-malware-detection-via-sdae-based-multi-view-static-feature-fusion/) |
| Play Protect stalkerware detection | 53% (Malwarebytes 100%) | [EFF](https://www.eff.org/deeplinks/2025/11/eff-teams-av-comparatives-test-android-stalkerware-detection-major-antivirus-apps) |
| Runtime permission acceptance | 84% | [SOUPS 2017](https://usenix.org/conference/soups2017/technical-sessions/presentation/bonne) |
| Permission-group scope comprehension | 6.1% | [USENIX Sec 2021](https://www.usenix.org/conference/usenixsecurity21/presentation/shen-bingyu) |
| Habituation onset | after 2nd exposure (fMRI) | [BYU](https://scholarsarchive.byu.edu/facpub/9306) |
| Data Safety location-label inconsistency | 56.1% | [IJACSA](https://thesai.org/Downloads/Volume17No5/Paper_17-An_Empirical_Analysis_of_Google_Play_Data_Safety_Disclosures.pdf) |
| Lumen ATS domains unknown to blocklists | 233 of 2,121 | [NDSS 2018](https://people.cs.umass.edu/~phillipa/papers/ndss18.pdf) |
| Digital-arrest losses 2024 | ₹1,935 crore, 1.23 lakh complaints | [Scroll](https://scroll.in/latest/1080247/over-38-lakh-cyber-fraud-complaints-since-2021-most-from-up-maharashtra-centre) |
| India installs blocked by Play Protect 2025 | >115 million | [TechCrunch](https://techcrunch.com/2025/11/20/google-steps-up-ai-scam-protection-in-india-but-gaps-remain) |
| Android share of Indian smartphones | ~96% (Pixel <1%) | [TechCrunch](https://techcrunch.com/2025/11/20/google-steps-up-ai-scam-protection-in-india-but-gaps-remain) |

---

## 3. Platform constraints and compliance

### 3.1 What a no-root, no-network app can and cannot do

| Capability | Status | Source |
|---|---|---|
| Enumerate installed apps | Allowed via QUERY_ALL_PACKAGES (API 30+); "antivirus apps" are an explicitly permitted use; Permissions Declaration Form + justification; deceptive use → account termination | [Play Help 10158779](https://support.google.com/googleplay/android-developer/answer/10158779?hl=en) |
| Read other apps' private data / Android/data | Impossible on API 30+; MANAGE_EXTERNAL_STORAGE "can affect your ability to publish" | [Android 11 storage](https://developer.android.com/about/versions/11/privacy/storage) |
| Read an installed app's APK for hashing/static analysis | Possible: `ApplicationInfo.sourceDir` is world-readable; no storage permission needed | (platform behaviour; verify per OEM) |
| Inspect network traffic | VpnService gives layer-3 metadata but needs sockets (INTERNET permission); TLS payload unreadable; **outside local-only tier** | [Panora Labs](https://in.linkedin.com/in/ahzaafs); [Cato](https://support.catonetworks.com/hc/en-us/articles/360007713437) |
| Read OTP notifications | Blocked on Android 15 for untrusted NotificationListenerServices | [Android 15 changes](https://developer.android.com/about/versions/15/behavior-changes-all) |
| See Private Space apps | Impossible while locked (only ROLE_HOME with ACCESS_HIDDEN_PROFILES) | [Android 15 changes](https://developer.android.com/about/versions/15/behavior-changes-all) |
| AccessibilityService for monitoring | Antivirus explicitly does not qualify as an accessibility tool; declaration + prominent disclosure; autonomous actions banned from 28 Jan 2026; **never requested by this app** | [Play Help 10964491](https://support.google.com/googleplay/android-developer/answer/10964491?hl=en); [Policy preview](https://support.google.com/googleplay/android-developer/answer/16585319) |
| Query Play Protect state | No direct API documented; Play Integrity `playProtectVerdict` / `appAccessRiskVerdict` are the sanctioned signals but **require Google servers → optional tier only** | [Play Protect client protections](https://developers.google.com/android/play-protect/client-protections); [Play Integrity verdicts](https://developer.android.com/google/play/integrity/verdicts) |
| Device attestation | SafetyNet turned down Jan 2025; Play Integrity replaces it; **optional tier only** | [SafetyNet deprecation](https://developer.android.com/training/safetynet/attestation) |
| Long-running background scans | Android 14 requires typed FGS; Android 15 caps `dataSync`/`mediaProcessing` at 6 h/24 h with `onTimeout()` crash on non-compliance; Android 16 applies job quotas to FGS-started jobs | [FGS types](https://developer.android.com/about/versions/14/changes/fgs-types-required?hl=de); [FGS timeout](https://developer.android.com/develop/background-work/services/fgs/timeout); [FGS changes](https://developer.android.com/develop/background-work/services/fgs/changes) |
| Remote wipe / anti-theft | Not supported for non-Device-Owner apps on Android 14+, and needs a server; **not pursued** | [AV-Comparatives](https://www.av-comparatives.org/tests/mobile-security-review-2025/) |

### 3.2 Android 14/15/16 behaviour changes that shape the design

Android 15 restricts accessibility, notification listener, device admin, overlay, usage access and SMS roles for sideloaded apps and asks approval before enabling them for apps installed via browsers, messaging apps and file managers ([Android Authority](https://androidauthority.com/android-15-restricted-settings-sideloading-3481098)). Android 16 blocks enabling accessibility access and sideloading permissions during active phone calls, with a dialog warning that scammers make this request ([Android Authority](https://www.androidauthority.com/android-16-phone-call-protections-3526068)), and adds an Advanced Protection switch that blocks 2G/WEP, blocks "install unknown apps", enables MTE, Theft Detection Lock and intrusion logging ([Android Authority teardown](https://www.androidauthority.com/android-16-advanced-protection-mode-security-features-apk-teardown-3545203/)). Our app must not re-implement these; it should detect whether they are on and guide the user to enable them. On the build side, targetSdk 36 disables the edge-to-edge opt-out and turns on predictive back ([Android 16 behaviour changes](https://developer.android.com/about/versions/16/behavior-changes-16)); apps targeting API 35+ with native code (LiteRT) must support 16 KB pages, hard-enforced on Play from 1 Feb 2027 ([16 KB page sizes](https://developer.android.com/guide/practices/page-sizes)).

### 3.3 Developer verification and the shrinking sideload channel

Google found "over 50 times more malware" from internet-sideloaded sources than Play; developer verification requirements take effect in Brazil, Indonesia, Singapore and Thailand on 30 Sept 2026 with global rollout 2027+, while ADB installs and an "advanced flow" remain ([Android Developers Blog](https://android-developers.googleblog.com/2025/08/elevating-android-security.html); [Android Authority](https://www.androidauthority.com/android-sideloading-changes-timeline-3679204/)). India's date is not confirmed. Sideload triage therefore stays valuable through the planning horizon but should be framed as one layer, not the product.

### 3.4 Google Play declarations

Only one declaration is needed in v1: **QUERY_ALL_PACKAGES** — written justification plus a short video demonstrating the core feature ([XDA](https://www.xda-developers.com/google-is-restricting-which-apps-can-see-the-other-installed-apps-on-your-device/?mid=1)). The NotificationListenerService (optional smishing path) needs prominent in-app disclosure and a matching Data Safety form entry. VpnService (declaration: "Device security (including anti-virus and firewall)" is a permitted non-core category but "being in one of these categories is not sufficient" ([Play Help 12564964](https://support.google.com/googleplay/android-developer/answer/12564964?hl=en))) is relevant only to the optional network tier. AccessibilityService is never requested (3.1). Google's own India fraud heuristic treats RECEIVE_SMS, READ_SMS, notification listener and Accessibility as the four abused permissions ([9to5Google](https://9to5google.com/2024/10/03/google-blocking-sideloaded-apps-india/)), so the app also avoids READ_SMS/RECEIVE_SMS and uses share-to-app plus an opt-in notification listener for smishing. The absence of INTERNET lets the Data Safety form declare "no data collected or shared" for every category, which must stay true.

### 3.5 DPDP Act 2023 and Rules 2025

The DPDP Rules were notified 13/14 Nov 2025; Rules 1, 2, 17–21 took effect on publication, and the core operational rules (3, 5–16, 22, 23) apply 18 months later, around May 2027 ([Mondaq](https://www.mondaq.com/india/data-protection/1708164/digital-personal-data-protection-rules-2025-notified); [SCC Online](https://www.scconline.com/blog/post/2025/12/26/digital-personal-data-protection-rules-2025-key-highlights/)). Rule 3 requires a standalone itemised notice of personal data and purposes with links for consent withdrawal and complaints; Rule 6 requires reasonable safeguards and breach notification to the Board within 72 hours ([Lawrbit](https://www.lawrbit.com/article/digital-personal-data-protection-rules-2025); [Seqrite](https://www.seqrite.com/blog/?p=9465)). Installed-app inventory, shared message text and permission-usage history are personal data even when processed only on the device. Local-only processing collapses most of the compliance surface — there is no transmission, no processor, no server breach — but the app still presents an itemised notice ("what we read, where it is stored, that nothing leaves the phone"), offers local export and delete, and must protect the local database (encrypted export, Keystore-backed keys, no world-readable files). The CCPA 2023 dark-pattern guidelines (false urgency, confirm-shaming, subscription traps), enforceable under the Consumer Protection Act 2019, govern billing and warning copy ([Mondaq](https://www.mondaq.com/article/1844140/ccpas-guidelines-on-dark-patterns-an-overview)).

---

## 4. Competitive analysis and differentiation

### 4.1 Feature matrix (AV-Comparatives 2025 products vs. this app)

| Feature | Avast/AVG | Avira | Bitdefender | ESET Prem. | G DATA | Google PP+OS | Kaspersky Prem. | Norton 360 | **This app (v1, local-only)** |
|---|---|---|---|---|---|---|---|---|---|
| **Zero network access (no INTERNET permission)** | No | No | No | No | No | No (cloud lookups) | No | No | **Yes — verifiable in system permission screen** |
| Anti-malware | Yes (cloud) | Yes | Yes | Yes | Yes | Yes (cloud) | Yes | Yes | Yes (bundled signatures + on-device ML triage) |
| Anti-theft | No | — | Yes | Yes | Yes | Yes (Find My Device) | Yes | No | **No — defer to Find My Device** |
| Web anti-phishing | Yes | No | Yes | Yes | Yes | Chrome Safe Browsing | Yes | Yes | On-device URL heuristics inside smishing check |
| App lock | No | Yes | Yes | Yes | Yes | No | Yes | No | v1.x (shared-device use case) |
| App permission audit | Yes | Yes | No | Yes | Yes | Yes | Yes | — | **Yes + local history + nudges** |
| Tracker SDK detection | — | — | — | — | — | — | — | — | **Yes (bundled Exodus signatures)** |
| Data Safety label cross-check | — | — | — | — | — | — | — | — | **Yes (bundled label snapshot)** |
| Stalkerware detection | — | — | — | — | — | 53% | Yes | — | **Yes (v1.0)** |
| Scam SMS detection | — | — | Yes (cloud) | Yes | — | Pixel only; no Hindi | — | Safe SMS | **English + Hinglish, on-device, no READ_SMS** |
| Sideload APK triage with explanation | — | — | — | — | — | Blocks, no appeal | — | — | **Yes (explain + choose)** |
| VPN | — | 100 MB/day | 200 MB/day | — | — | — | Unlimited | Withdrawn in India | **No** |
| Fraud reporting (1930/Chakshu) | — | — | — | — | — | — | — | — | **Yes (dialer/share intents)** |

Sources: [AV-Comparatives 2025](https://www.av-comparatives.org/tests/mobile-security-review-2025/) (cloud dependence shown by the Play Protect cloud-request bug); [Bitdefender India](https://www.bitdefender.com/en-in/consumer/mobile-security-android); [Norton India](https://buy-static.norton.com/norton/ps/ad/pages/in/in_en_nort_pla.html); [EFF](https://www.eff.org/deeplinks/2025/11/eff-teams-av-comparatives-test-android-stalkerware-detection-major-antivirus-apps); [Android Authority](https://androidauthority.com/pixel-scam-detection-google-messages-global-3711361). Every tested product ships at least one online feature (cloud scanning, VPN, breach monitoring, web protection), so none can make the no-INTERNET claim.

### 4.2 What to adopt from open-source tools

**Hypatia** (AGPL-3.0) demonstrates a ClamAV-style signature scanner that scans 1 MB in ~20 ms and 40 MB in ~1,000 ms, uses <120 MB RAM, works fully offline except for DB downloads, and runs under 1,000 SLOC ([F-Droid Hypatia](https://f-droid.org/en/packages/us.spotco.malwarescanner/)). Adopt the architecture (compact signature DBs, scan-on-install, realtime scan off by default) but go one step further: bundle the DBs instead of downloading them. Write our own engine to keep licensing flexible. **App Manager** combines per-app tracker/library static analysis with permission views ([GitHub](https://github.com/MuntashirAkon/AppManager/releases)). **Exodus Privacy** rules (namespace-prefix and regex signatures) are reusable for SDK labelling and small enough to bundle ([arXiv 2607.02627](https://arxiv.org/pdf/2607.02627)). **TESSERACT** is the evaluation harness for the ML component on the development side ([S2Lab](https://s2lab.cs.ucl.ac.uk/tesseract)). **TrackerControl**'s VpnService firewall model ([F-Droid](https://f-droid.org/en/packages/net.kollnig.missioncontrol.fdroid/)) is the reference for the optional network tier only.

### 4.3 Where to differentiate

Six positions incumbents do not occupy: (1) **zero network access** — no INTERNET permission, so the installed-app list and shared messages provably never leave the device; this answers the "installed-app inventory is personal and sensitive data" concern in Play's own policy ([Play Help 10158779](https://support.google.com/googleplay/android-developer/answer/10158779?hl=en)) and makes the DPDP posture trivially auditable; (2) **Data Safety label cross-check** — no OS or vendor feature does this, and labels are wrong often enough to matter (Section 2.4); (3) **permission history with opportune nudges** — Android's dashboard shows 24h/7d but awareness stays low (Section 2.3); (4) **stalkerware/dual-use detection** — Play Protect at 53%, India #3 globally; (5) **India scam layer** — explainable sideload triage, Hinglish smishing, 1930/Chakshu reporting, for the 96% non-Pixel base; (6) **honest billing and battery** — the top complaint driver for incumbents is auto-renewal at 2–3x the introductory price ([Unstar](https://unstar.app/hi/blog/norton-360-mcafee-bitdefender-avast-lookout-mobile-security-apps-ranked-2026)), and users perceive battery drain despite labs finding none, so show our own consumption in-app. Price anchor: India street prices for mobile-only security run ₹51–₹399/yr (Bitdefender via resellers) and ₹127–₹199/yr (Quick Heal), so a ₹99–₹299/yr plan with renewal at the same price is the realistic position ([DealsMagnet](https://www.dealsmagnet.com/deal/bitdefender-1-device1-year-mobile-security-android-16hnIidO); [Techjockey](https://techjockey.com/category/antivirus-software/free)). Explicitly not pursued: consumer VPN (Norton withdrew in-country VPN use in India ([Norton India](https://buy-static.norton.com/norton/ps/ad/pages/in/in_en_nort_pla.html))), anti-theft (Find My Device; remote wipe impossible; needs a server), and accessibility-based behavioural monitoring.

---

## 5. Feature roadmap by phase

Each feature lists the user story, acceptance criteria (AC) and the research that justifies it. Every check in every phase produces a typed `CheckResult` (`supported / pass / attention / unavailable / error`, with evidence, timestamp and confidence) and every user-visible finding is rendered as the five-part card (What we checked → What we found → Why it matters → Fix → Verify again).

### 5.1 MVP (v0.1–v0.9) — "Know what is on your phone and whether it is safe — without sending anything anywhere"

Goal: a credible, Play-compliant, fully offline core that produces a status summary from static facts, scans for known threats from bundled signatures, triages unknowns on-device, and handles the single highest-yield India scenario (sideloaded look-alike APK). No INTERNET permission, no SMS permission, no accessibility.

| # | Feature | User story | Acceptance criteria | Research justification |
|---|---|---|---|---|
| M1 | **App inventory & status summary** | As a user I open the app and see one status (Protected / Needs attention / At risk), three sub-statuses (privacy, device stability, money) and the top three actionable findings. | Inventory of user-installed apps via PackageManager with QUERY_ALL_PACKAGES declared; status aggregated on-device in <2 s for 200 apps; no numeric score on Home (numeric drill-down is an A/B candidate); no fabricated percentages; sub-status drill-down lists contributing findings. | Positive safety framing ([Campus Technology](https://campustechnology.com/articles/2014/10/30/for-mobile-users-positive-safety-messages-more-effective-than-security-warnings.aspx)); three harm categories ([CERIAS](https://www.cerias.purdue.edu/assets/symposium/2016-posters/CB1-B18.pdf)); multi-level indicator with drill-down ([Emerald](https://emerald.com/insight/content/doi/10.1108/ICS-11-2020-0182/full/html)); "no unexplained giant score" (external review). |
| M2 | **Typed check results & finding cards** | As a user every finding tells me what was checked, what was found, why it matters, how to fix it, and lets me verify the fix. | `CheckResult` sealed model with status, evidence list, timestamp, confidence; "unavailable" shown honestly when the OS blocks a check (e.g., Private Space, Android <11); every card has a Fix action that deep-links to the exact Settings screen and a "Verify again" that re-runs that single check. | Transparency must pair with control ([LMU](https://www.medien.ifi.lmu.de/pubdb/publications/pub/bemmann2022mobilehci/bemmann2022mobilehci.pdf)); NN/g constructive error messaging ([NN/g](https://www.nngroup.com/articles/error-message-guidelines/)); external review items 1–2. |
| M3 | **Bundled signature scan (on-demand + on-install)** | As a user I tap Scan and within seconds know whether any installed app or downloaded APK matches a known threat, and I can see how old the threat database is. | Signature DB (SHA-256 hashes, package/cert pairs, ClamAV-style byte patterns) bundled in `assets/db/` with a manifest carrying version, build date and checksum; `PACKAGE_ADDED` triggers an expedited scan of the new app; full scan of 100 apps <60 s on a 3 GB device; real progress only (current app name and count); Home and Settings show "Threat database vX, built DD Mon YYYY, N days old", amber at >30 days with "update the app from Play to refresh"; scan runs in WorkManager or a user-initiated `dataSync` FGS that stops within the 6 h cap. | Hypatia footprint and throughput ([F-Droid](https://f-droid.org/en/packages/us.spotco.malwarescanner/)); FGS 6 h cap ([FGS timeout](https://developer.android.com/develop/background-work/services/fgs/timeout)); no fake scan animations (external review). |
| M4 | **On-device ML triage with rejection** | As a user, an app that signatures cannot classify is triaged on-device and marked clear, flagged, or "needs review" — never guessed. | LiteRT INT8 model ≤2 MB on static features (permissions, API strings, intents, cert/install metadata) bundled with a feature spec; inference <50 ms per app; threshold/conformal rejection band producing `attention` with confidence shown; model version and training window shown in Settings; no sample ever leaves the device. | Inference solved ([citedrive](https://www.citedrive.com/en/discovery/a-lightweight-framework-for-android-malware-detection-via-sdae-based-multi-view-static-feature-fusion/)); rejection AUT ([ar5iv 2402.01359](https://ar5iv.labs.arxiv.org/html/2402.01359)); NNAPI deprecated, use LiteRT ([NNAPI migration](https://developer.android.com/ndk/guides/neuralnetworks/migration-guide)). |
| M5 | **Sideload APK triage** | As a user who just installed an APK from WhatsApp, I get a clear explanation of why it looks like a fake bank/government app and a choice to uninstall or keep. | Install source via `PackageManager.getInstallSourceInfo()`; rule: installer is browser/messaging/file manager AND app requests RECEIVE_SMS/READ_SMS/notification listener/accessibility/overlay/device admin; bundled Indian bank/UPI/RBI/RTO/KYC brand list with known-good signing certificates; label/icon similarity + cert mismatch → `attention`; card explains the specific permission and why it enables OTP theft; one-tap uninstall via `ACTION_DELETE`. | FatBoyPanel pattern ([Infosecurity](https://www.infosecurity-magazine.com/news/mobile-malware-indian-banks/)); Google's four abused permissions ([9to5Google](https://9to5google.com/2024/10/03/google-blocking-sideloaded-apps-india/)); no-appeal criticism ([Reclaim The Net](https://reclaimthenet.org/sideloading-under-fire-googles-new-move-to-block-apps-raises-eyebrows)); cert-mismatch over code similarity ([arXiv 1811.08520](https://arxiv.org/pdf/1811.08520v1.pdf)). |
| M6 | **Static permission audit** | As a user I can see for each app which dangerous permissions it holds, in plain language that says what data, when and why it matters. | Per-app list of granted dangerous and special permissions with scope-specific explanation text; "rarely used app still holds X" uses `UsageStatsManager` only after the user grants Usage access via Settings; deep link to the system app-info screen for revocation. | 6.1% comprehension of system text ([USENIX Sec 2021](https://www.usenix.org/conference/usenixsecurity21/presentation/shen-bingyu)); revocations cluster on rarely used apps ([SOUPS 2024](https://www.usenix.org/conference/soups2024/presentation/prange)). |
| M7 | **OS-settings guidance** | As a user I get a checklist of OS protections (Play Protect, unknown-sources, Advanced Protection, Private Space) with one tap to each setting. | Detect state where an API exists (`Settings.Secure` install-unknown-apps per installer, developer options, lock screen set); otherwise show instructions; `unavailable` where the OS version lacks the feature. | OS now covers OTP redaction, Private Space, 2G/WEP blocking, sideload lock ([Android 15](https://developer.android.com/about/versions/15/behavior-changes-all); [Android Authority](https://www.androidauthority.com/android-16-advanced-protection-mode-security-features-apk-teardown-3545203/)). |
| M8 | **Local scan history & "what changed" timeline** | As a user I can see every past scan and what changed between them (new app, removed app, permission added, database updated, finding resolved). | Room-backed `ScanRun` and `ChangeEvent` tables; History tab shows runs and a diff timeline; retention configurable (default 180 days); all local. | Permission-state logging value ([SOUPS 2025 poster](https://www.usenix.org/system/files/soups2025_poster26_abstract-winterhalter-permwatch.pdf)); external review item 4. |
| M9 | **Consent & privacy foundations** | As a user I see an itemised list of what the app reads, where it is stored, and that nothing leaves my phone — and I can verify the app has no internet permission. | Standalone DPDP-style notice; "Verify: this app has no Internet permission" link to the system permission screen; local delete-all; no analytics SDK, no remote config; the app never asks for OTPs, bank credentials or Accessibility. | DPDP Rule 3 ([Lawrbit](https://www.lawrbit.com/article/digital-personal-data-protection-rules-2025)); chilling effect of raw data ([LMU](https://www.medien.ifi.lmu.de/pubdb/publications/pub/bemmann2022mobilehci/bemmann2022mobilehci.pdf)); scam-resistant rule (external review). |

### 5.2 v1.0 release — "Privacy audit, scam shield, and alerts you will actually notice"

| # | Feature | User story | Acceptance criteria | Research justification |
|---|---|---|---|---|
| R1 | **Permission history & opportune nudges** | As a user I can see when each app gained or lost a permission over time and get a weekly digest after I finish using an app, not when I install it. | Daily WorkManager snapshot + `PACKAGE_CHANGED` events into Room; per-app timeline; digest notification at most weekly, when idle and charging; digest offers "review these 3 apps". | PermWatch/low awareness ([SOUPS 2025 poster](https://www.usenix.org/system/files/soups2025_poster26_abstract-winterhalter-permwatch.pdf)); opportune moments ([SOUPS 2024](https://www.usenix.org/conference/soups2024/presentation/prange)); habituation from frequent notifications ([SOUPS 2019](https://usenix.org/conference/soups2019/presentation/vance)). |
| R2 | **Tracker SDK detection + bundled Data Safety cross-check** | As a user I see which tracking SDKs an app embeds and whether that contradicts its Play Data Safety label. | Static scan of each APK's dex string table against bundled Exodus signatures; bundled snapshot of Data Safety labels for the top ~2,000 apps by India installs (refreshed with each app update, dated in the UI); card shows "Declares: no data shared / Found: 4 advertising SDKs"; apps outside the snapshot show `unavailable` for the label row but still show SDK evidence. | Exodus prevalence and limits ([Research Live](https://www.research-live.com/article/news/majority-of-android-apps-have-hidden-trackers/id/5031202)); label divergence ([PoPETs 2026](https://petsymposium.org/popets/2026/popets-2026-0117.php); [IJACSA](https://thesai.org/Downloads/Volume17No5/Paper_17-An_Empirical_Analysis_of_Google_Play_Data_Safety_Disclosures.pdf)); users trust labels most ([arXiv 2511.13576](https://arxiv.org/pdf/2511.13576)). |
| R3 | **On-device smishing check (share-to-app + optional notification listener)** | As a user I can share a suspicious SMS/WhatsApp message to the app, or opt in to automatic checks of incoming message notifications, and get a verdict with the reason — nothing is uploaded. | No READ_SMS/RECEIVE_SMS; `ACTION_SEND` share target; optional NotificationListenerService with prominent disclosure; bundled lexicon (urgency/brand terms in English + Hinglish), URL heuristics (shortener list, APK/.apk links, IP-literal hosts, look-alike bank domains, punycode) and a small on-device text model; verdict explains the cue; "Report to Chakshu / call 1930" via share and dial intents. | URLs most predictive ([GWU](https://scholarspace.library.gwu.edu/concern/gw_etds/9880vr75m)); 98.5% on Mishra–Soni ([IJS](https://www.ijs.uobaghdad.edu.iq/index.php/eijs/article/view/8119)); English-only dataset gap ([Mendeley](https://data.mendeley.com/datasets/f45bkkt8pr/1)); Google's abused permissions ([9to5Google](https://9to5google.com/2024/10/03/google-blocking-sideloaded-apps-india/)); reporting channels ([Razorpay](https://razorpay.com/learn/bank-frauds-in-india/)). |
| R4 | **Stalkerware / dual-use detection** | As a user I am told if an app can secretly report my location, messages or calls to someone else, with safety guidance. | Bundled stalkerware package/cert list plus heuristic (hidden launcher icon + device admin or accessibility + location/SMS/call-log + unknown source); dedicated safety flow with "this may be visible to the person who installed it"; no automatic uninstall; abuse-case review (false accusation, coercive family monitoring). | Play Protect 53% ([EFF](https://www.eff.org/deeplinks/2025/11/eff-teams-av-comparatives-test-android-stalkerware-detection-major-antivirus-apps)); India #3 ([Securelist](https://securelist.com/stateofstalkerware2023/112135)); only Kaspersky offers it ([AV-Comparatives](https://www.av-comparatives.org/tests/mobile-security-review-2025/)). |
| R5 | **Polymorphic critical alerts** | As a user, the rare critical warning looks different from routine status and from the last critical warning, so I notice it. | Distinct high-importance channel + full-screen in-app sheet; ≥4 layout/colour/icon variants with fixed, hard-to-spoof chrome; routine notifications silent; one critical alert per incident. | fMRI drop after 2nd exposure, polymorphic resistance ([BYU](https://scholarsarchive.byu.edu/facpub/9306); [MISQ](https://aisel.aisnet.org/misq/vol42/iss2/3)). |
| R6 | **Encrypted export** | As a user I can export my scan history and findings as an encrypted file to share with a helper or keep. | AES-GCM with a user passphrase (PBKDF2) so the file opens off-device; written via `ACTION_CREATE_DOCUMENT`; import on another device supported. | External review item 4; DPDP export expectations ([Lawrbit](https://www.lawrbit.com/article/digital-personal-data-protection-rules-2025)). |
| R7 | **Lab certification & billing transparency** | As a prospective user I can see independent certification and a renewal price identical to the first-year price. | Submission to AV-Comparatives and AV-TEST with a stated offline methodology; Play Billing (communicates through the Play Store app, not our INTERNET permission — verify in the merged manifest); same-price renewal; reseller coupon redemption. | Certification criteria ([AV-Comparatives](https://www.av-comparatives.org/tests/mobile-security-review-2025/)); renewal complaints ([Unstar](https://unstar.app/hi/blog/norton-360-mcafee-bitdefender-avast-lookout-mobile-security-apps-ranked-2026)). |

### 5.3 v1.x — "More of India, still offline"

| # | Feature | User story | Acceptance criteria | Research justification |
|---|---|---|---|---|
| X1 | **Wi-Fi open/WEP audit** | As a user on public Wi-Fi I am warned about open or WEP networks and pointed to Advanced Protection. | `WifiManager`/`ConnectivityManager` capability checks only (no probes, no sockets); `unavailable` where location permission is declined. | OS overlap ([Android Authority](https://www.androidauthority.com/android-16-advanced-protection-mode-security-features-apk-teardown-3545203/)). |
| X2 | **App lock & shared-device privacy** | As a user on a shared family phone I can lock the security app behind biometrics. | BiometricPrompt; lock on background; no accessibility use. | NBU shared-device finding ([Google Design](https://design.google/library/connectivity-culture-and-credit)); app lock is a paid-tier norm ([AV-Comparatives](https://www.av-comparatives.org/tests/mobile-security-review-2025/)). |
| X3 | **Regional languages** | As a Hindi/Bengali/Tamil/Telugu/Marathi speaker I use the app and the smishing classifier in my language. | UI in 6 Indic languages with Noto UI cuts; per-language lexicon and model shipped as bundled assets once offline evaluation reaches ≥0.95 precision. | Language gap in Google Messages ([Android Authority](https://androidauthority.com/pixel-scam-detection-google-messages-global-3711361)); NBU principle 6 ([Google Design](https://design.google/library/connectivity-culture-and-credit)). |
| X4 | **Bundled authorised-lender check** | As a user considering a loan app I can check it against the RBI/Google list of authorised digital lending apps. | Bundled list snapshot with date; "not on list as of DD Mon" is informational. | RBI/Google list ([TechCrunch](https://techcrunch.com/2025/11/20/google-steps-up-ai-scam-protection-in-india-but-gaps-remain)). |
| X5 | **Permission-use anomaly** | As a user I am told when an update adds a dangerous permission to a sideloaded app or an app starts using a permission it never used. | Diff permission sets across versions from the local history; opt-in usage stats; critical channel only for sideloaded apps gaining SMS/accessibility/overlay. | Permission-state logging ([SOUPS 2025 poster](https://www.usenix.org/system/files/soups2025_poster26_abstract-winterhalter-permwatch.pdf)); Bitdefender "App Anomaly Detection" as market signal ([Bitdefender India](https://www.bitdefender.com/en-in/consumer/mobile-security-android)). |
| X6 | **Family/elder protection (offline)** | As a caregiver I can import an elder's encrypted export on my phone and read it. | Uses R6 export/import; no linking service, no sync. | Digital-arrest targeting ([Business Today](https://www.businesstoday.in/amp/tech-today/story/from-digital-arrest-to-upi-traps-inside-indias-rising-digital-payment-scams-504266-2025-11-29)); parental-control abuse risks ([arXiv 2012.06502](https://arxiv.org/pdf/2012.06502)). |

### 5.4 Optional network-enabled tier — only if the owner lifts the local-only rule

These features all require an `INTERNET` permission and, in most cases, a backend. They are documented so the decision is explicit; none ships in v1.

| # | Feature | Why it needs network | Research justification |
|---|---|---|---|
| N1 | **Play Integrity verdicts** (device integrity, `playProtectVerdict` = Play Protect off, `appAccessRiskVerdict` = capturing/controlling apps) | Token must be requested from and decrypted via Google servers | [Play Integrity verdicts](https://developer.android.com/google/play/integrity/verdicts); stalkerware disables Play Protect ([EFF](https://www.eff.org/deeplinks/2025/11/eff-teams-av-comparatives-test-android-stalkerware-detection-major-antivirus-apps)) |
| N2 | **Live Data Safety label fetch** for apps outside the bundled snapshot | Play listing lookup | [arXiv 2511.13576](https://arxiv.org/pdf/2511.13576) |
| N3 | **Cloud hash reputation / commercial feeds** (VirusTotal, Koodous) | API calls; public VirusTotal API barred from commercial use | [VirusTotal docs](https://docs.virustotal.com/reference/public-vs-premium-api) |
| N4 | **VpnService tracker firewall and observed-behaviour label verification** | User-space TCP/UDP stack needs sockets; Play VpnService declaration | [F-Droid TrackerControl](https://f-droid.org/en/packages/net.kollnig.missioncontrol.fdroid/); [NDSS 2018](https://people.cs.umass.edu/~phillipa/papers/ndss18.pdf) |
| N5 | **Over-the-air signature/model deltas** between app releases | Download | Freshness gap discussed in 7.4 |
| N6 | **Consented "needs review" sample submission** to the labelling queue | Upload | Active-learning budgets ([ar5iv 2402.01359](https://ar5iv.labs.arxiv.org/html/2402.01359)) |

---

## 6. UI/UX specification

### 6.1 Design system: Material 3 Expressive, applied conservatively

Google's Expressive programme (46 studies, 18,000+ participants) reports key elements spotted up to 4x faster and an erased usability age gap for users 45+, but also warns that a "strong minority" prefers calmer designs, that over-reach (removing labels, breaking list conventions) reduced usability, and that the style "is not suited to every interface, such as banking" ([Google Design](https://design.google/library/expressive-material-design-google-research)). A security manager sits close to banking in seriousness. Adopt: high-contrast containment to group findings by severity, larger primary action buttons, and Expressive colour on the Home status. Avoid: spring motion on warnings (use `MotionScheme.standard()` for alert surfaces), unlabeled icons, and non-list layouts for app lists. Target Compose Material3 1.5.0 if FloatingToolbar/ButtonGroup are needed; otherwise stay on stable 1.4.0 ([Compose Material3 releases](https://developer.android.com/jetpack/androidx/releases/compose-material3)). Brand is expressed via colour and type tokens, not novel navigation.

### 6.2 Navigation model

A visible `NavigationBar` with four destinations: **Home**, **Apps**, **History**, **Settings**. NN/g's 179-participant study found hidden navigation cut discoverability by more than 20% and recommends showing destinations visibly when there are four or fewer ([NN/g](https://www.nngroup.com/articles/hamburger-menus/)). Scan is launched from a prominent bottom-anchored button on Home, keeping primary actions in the thumb zone ([PolyU reachability review](https://ira.lib.polyu.edu.hk/bitstream/10397/116791/1/Lee_Perceived_User_Reachability.pdf)). Apps contains the privacy audit and permission manager as segmented views; History contains scan runs, the "what changed" timeline and past alerts. `ListDetailPaneScaffold` gives two panes at Expanded width on foldables/tablets ([Canonical layouts](https://developer.android.com/develop/ui/compose/layouts/adaptive/canonical-layouts)). Onboarding is ≤3 screens with skip (consent + "no internet permission" verification, permission explanation, first scan).

### 6.3 Screen-by-screen

**Home.** One status line ("Protected" / "Needs attention" / "At risk") with icon and text, three sub-status chips (Privacy, Device, Money), then the **top three actionable findings** as cards. A bottom-anchored "Scan now" button. Quiet lines: "Last scan 2 h ago · Threat database v2026.10.2, 5 days old" (amber past 30 days) and "This app used 0.4% battery today". No numeric score, no animated "deep scan" theatre, no percentages that are not measured ([NN/g error guidelines](https://www.nngroup.com/articles/error-message-guidelines/)).

**Scan.** A determinate progress indicator (not a skeleton; Viget's n=136 study found skeletons perceived as slower ([Viget](https://www.viget.com/articles/a-bone-to-pick-with-skeleton-screens))) with the current app name and count — real progress only. Results grouped: Threats (critical), Needs review (ML-rejected), Privacy findings, Unavailable checks, Clean. Empty result reads "All 143 apps checked, no threats found against database v2026.10.2" only after completion — never "No threats" while scanning ([NN/g empty states](https://www.nngroup.com/articles/empty-state-interface-design/)).

**Finding card (shared component).** Five sections in fixed order: *What we checked* (e.g., "Permissions and install source of RTO Challan"), *What we found* (evidence list with timestamp and confidence), *Why it matters* (one plain sentence, harm category chip), *Fix* (primary button with Settings deep link or Uninstall), *Verify again* (re-runs this check and updates status). `unavailable` and `error` states say why ("Android 15 hides Private Space apps").

**Apps — privacy audit.** Dense list sorted by status; each row: icon, name, install-source badge, tracker count, label-mismatch badge. Detail: Data Safety declared vs. found table (or `unavailable` if not in snapshot), tracker SDKs with category, permissions, history timeline. Bottom actions: "Open app settings", "Uninstall", "Report".

**Apps — permission manager.** Pivot by permission (Location, Camera, Microphone, SMS, Contacts, Accessibility, Overlay, Device admin, Notification access, Usage access). Each permission screen replaces the system group name with a scope-specific sentence ("Can read every SMS including bank OTPs") and lists apps, with "rarely used" chips when Usage access is granted. Deep link to the system screen per app.

**Critical alert.** Full-screen sheet; polymorphic variant per incident; fixed header chrome with the app wordmark; icon + text severity; exactly two primary choices ("Uninstall" / "Keep and remind me later") plus "Why is this flagged?" expanding into the finding card. Stalkerware variant adds the visibility warning and resources link.

**History.** Tabs: Scans (runs with database version used), Changes (timeline: app added/removed, permission granted/revoked, database updated, finding resolved), Alerts. Export button (encrypted).

**Smishing check.** Reached via share sheet or Home shortcut; paste/share box; verdict card with highlighted cues; "Report to Chakshu" and "Call 1930" buttons; history of past checks (local).

**Settings.** Privacy & data (itemised notice, "verify no internet permission", delete all), Scan schedule (default weekly, charging + idle), Databases (signature/tracker/scam-rule/lexicon/label-snapshot/model versions, build dates, "update the app to refresh"), Notification listener opt-in, Usage access, Battery usage, Language, Theme, About/certifications, Report a problem (1930, Chakshu, cybercrime.gov.in).

### 6.4 Warning design rules (from habituation research and the scam-resistant rule)

1. One critical notification channel; everything else silent/low importance ([SOUPS 2019](https://usenix.org/conference/soups2019/presentation/vance)).
2. Critical warnings are polymorphic across ≥4 variants but keep a constant, hard-to-spoof chrome ([BYU](https://scholarsarchive.byu.edu/facpub/9293); spoofing trade-off in [Schneier comments](https://www.schneier.com/blog/archives/2015/03/how_we_become_h.html)).
3. Positive safety framing for status; "risk" language only inside actionable findings ([Campus Technology](https://campustechnology.com/articles/2014/10/30/for-mobile-users-positive-safety-messages-more-effective-than-security-warnings.aspx)).
4. Three-tier indicator that always drills into evidence ([Emerald](https://emerald.com/insight/content/doi/10.1108/ICS-11-2020-0182/full/html)).
5. Every warning pairs with a one-tap control ([LMU](https://www.medien.ifi.lmu.de/pubdb/publications/pub/bemmann2022mobilehci/bemmann2022mobilehci.pdf)).
6. Red reserved for critical, actionable findings ([NN/g](https://www.nngroup.com/articles/error-message-guidelines/)).
7. Digests, not interrupts, for permission hygiene, at opportune moments ([SOUPS 2024](https://www.usenix.org/conference/soups2024/presentation/prange)).
8. In-context micro-survey on a sample of decisions to measure comprehension, stored locally ([SOUPS 2017](https://usenix.org/conference/soups2017/technical-sessions/presentation/bonne)).
9. **Scam-resistant rule:** the app never asks for an OTP, a bank credential, a card number or Accessibility access, and says so in onboarding — so a fake "security app" asking for these is recognisable.

### 6.5 Accessibility

Minimum 48×48 dp touch targets on custom elements via `sizeIn(minWidth = 48.dp, minHeight = 48.dp)` ([Android Accessibility Help](https://support.google.com/accessibility/android/answer/7101858?hl=en)). Text in sp, never dp; test every screen at Android 14's 200% non-linear font scale ([Flutter migration note](https://docs.flutter.dev/release/breaking-changes/android-14-nonlinear-text-scaling-migration)). Manual TalkBack pass per screen plus Espresso/Robolectric accessibility checks in CI ([Make apps more accessible](https://developer.android.com/guide/topics/ui/accessibility/apps)). Severity by icon + text, never colour alone. WCAG 2.x AA as the gate, APCA as an additional check ([W3C APCA model](https://www.w3.org/WAI/GL/task-forces/silver/wiki/Visual_Contrast_of_Text_Subgroup/APCA_model)).

### 6.6 India localisation

Noto Sans UI cuts (Devanagari UI, Bengali UI, Malayalam UI); body text for tall scripts at 15–16 sp versus 14 sp for English, line-height ≥1.5–1.6 ([m1.material.io Typography](https://m1.material.io/style/typography.html); [Google Fonts Knowledge](https://fonts.google.com/knowledge/using_type/language_support_in_fonts)). Noto Indic ships Regular and Bold only, so Medium maps to Regular/Bold. Follow NBU principle 8 — denser information with clear containment; offline-first states are the default state here; icons alongside text ([Google Design NBU](https://design.google/library/connectivity-culture-and-credit)). Trust cue at first run: "Your app list never leaves your phone — this app has no internet permission. Tap to verify."

### 6.7 Dark mode and motion

Light theme default (positive polarity yields better acuity ([Düsseldorf repository](https://docserv.uni-duesseldorf.de/servlets/DerivateServlet/Derivate-31413))); dark mode follows system with APCA-checked contrast. Expressive spring motion for navigation and status reveal; standard scheme and ~200–300 ms durations for alerts and findings; honour "Remove animations".

### 6.8 Component list

`NavigationBar` (4 items); `StatusSummary` (text + icon, three chips); `FindingCard` (five-section); `CategoryChip`; `ScanProgress` (determinate + current item); `FindingRow`; `CriticalAlertScreen` (variants A–D); `AppRow`; `LabelComparisonTable` (declared vs found / unavailable); `PermissionTimeline`; `PermissionExplainer`; `ChangeEventRow`; `DatabaseVersionLine` (version, date, age, amber state); `ConsentItem`; `VerifyNoInternetButton`; `SettingsListItem`; `EmptyState`; `TrustBanner`; `BatteryUsageLine`; `ReportButton` (1930 / Chakshu); `ExportDialog`.

---

## 7. Technical architecture and performance budgets

### 7.1 Stack

Kotlin 2.x (strong skipping default since 2.0.20 ([Strong skipping](https://developer.android.com/develop/ui/compose/performance/stability/strongskipping))) + Jetpack Compose BOM ≥ 2025.12 (verify the `isPausableCompositionInPrefetchEnabled` flag state in the pinned Foundation version ([Android Developers Blog, Dec 2025](https://android-developers.googleblog.com/2025/12/whats-new-in-jetpack-compose-december.html))). Compose matches Views at 0.21% scroll jank; TTID 2.5% and TTFD 13% slower, recovered with profiles ([Hero benchmarks](https://developer.android.com/develop/ui/compose/performance/herobenchmark)). Architecture: MVI (single immutable `UiState` per screen, sealed intents, unidirectional flow). DI: Hilt — build-time graph, no runtime lookup ([Koin vs Hilt](https://insert-koin.io/docs/intro/koin-vs-hilt)). Persistence: Room (FTS4 for app/finding search ([ProAndroidDev](https://proandroiddev.com/scaling-android-search-room-fts4-vs-sql-like-b2a8232cbd12))), Proto DataStore for settings, Android Keystore AES/GCM for export keys (security-crypto is deprecated ([AndroidX Security](https://developer.android.com/jetpack/androidx/releases/security))). Background: WorkManager for scheduled scans and permission snapshots; App Startup `InitializationProvider` ([App Startup](https://developer.android.com/topic/libraries/app-startup)). **No networking library, no OkHttp, no analytics SDK, no Firebase SDK in the app.** Images: Coil 3 (local icons only). Serialization: kotlinx.serialization for bundled JSON assets (parsed once, cached in Room on first run and after each app update).

v1.0 is a **single Gradle module** (`:app`) organised package-by-feature (Section 13); `:baselineprofile` and `:benchmark` are the only additional modules. Modularise into `:core`/`:feature`/`:engine` modules only after v1.0 if build times demand it.

### 7.2 Foreground services and background work

User-initiated full scan: `dataSync` FGS (`FOREGROUND_SERVICE_DATA_SYNC`), checkpointing to Room every 10 apps, `onTimeout()` → `stopSelf()` and resume via WorkManager; well under the 6 h/24 h envelope ([FGS timeout](https://developer.android.com/develop/background-work/services/fgs/timeout)). Scheduled scans and permission snapshots: `PeriodicWorkRequest` with `requiresCharging` and `requiresDeviceIdle`; no network constraints because there is no network; Doze batches these into maintenance windows ([Doze and App Standby](https://developer.android.com/training/monitoring-device-state/doze-standby)). On-install scan: `PACKAGE_ADDED` receiver → expedited `OneTimeWorkRequest`. Never request battery-optimisation exemption. Never start FGS from `BOOT_COMPLETED`.

### 7.3 On-device ML (LiteRT) and drift strategy

Model: static-feature INT8 MLP/CNN, ≤2 MB, trained **offline on the development side** on AndroZoo + MalRadar + CICMalDroid under TESSERACT constraints (C1 temporal training consistency, C2 window consistency, C3 ~10% malware ratio) ([ar5iv 2402.01359](https://ar5iv.labs.arxiv.org/html/2402.01359)). Runtime: LiteRT via Google Play services with XNNPACK CPU as the default path (sub-10 ms expected; GPU delegate optional — "up to 5x" but adds variance on low-end SoCs ([LiteRT delegates](https://developers.google.com/edge/litert/performance/delegates))); NNAPI deprecated ([NNAPI migration](https://developer.android.com/ndk/guides/neuralnetworks/migration-guide)). Because LiteRT-in-Play-services downloads the runtime through Play services (not our process), confirm in the merged manifest that no INTERNET permission is pulled in; if it is, ship the LiteRT runtime bundled instead. Decision policy: classification with rejection — scores inside the uncertain band produce `attention` ("needs review"), with the confidence shown. Drift: monthly TESSERACT-style evaluation on a rolling holdout; retrain when monthly F1 drops >5 points or quarterly at minimum; uncertainty-sampling active learning at 5–10%/month over public corpora and lab samples ([ar5iv 2402.01359](https://ar5iv.labs.arxiv.org/html/2402.01359)). Because no field samples return, the training distribution lags the wild; the UI shows model version and training window so the user can judge. Native LiteRT libs trigger the 16 KB page-size rule: AGP ≥ 8.5.1, NDK ≥ r28, `zipalign -c -P 16` in CI ([16 KB page sizes](https://developer.android.com/guide/practices/page-sizes)).

### 7.4 Bundled database pipeline and the freshness trade-off

Development-side nightly job merges (a) hash lists of confirmed malicious APKs from public datasets, lab samples and licensed feeds (licensed for redistribution in-app), (b) Exodus tracker signatures, (c) stalkerware package/cert list, (d) Indian bank/UPI/government brand and certificate allowlist, (e) scam-permission rules, (f) smishing lexicon and URL heuristics, (g) Data Safety label snapshot, (h) the triage model — into versioned JSON/TFLite assets with a signed `manifest.json` (version, build date, SHA-256 per file). These ship **inside the APK**; the client verifies checksums at first run, loads into Room, and records the version in the History timeline. **Freshness implication, stated honestly:** the database is only as new as the user's installed app version. Play auto-updates run on the user's schedule, so a user who updates monthly has a 30-day-old database; zero-day samples that cloud products catch in hours will be missed by signatures and must be caught, if at all, by the ML triage and the rule-based scam-permission check. Mitigations: fortnightly data-only releases on a dedicated track; the `DatabaseVersionLine` on Home turns amber at >30 days and red at >90 with a one-tap "Update from Play"; the permission/behaviour rules do not depend on signatures. Payload budget: all bundled assets <12 MB compressed so the APK stays under 25 MB.

### 7.5 Performance budgets

| Metric | Budget | Play vitals anchor | Source |
|---|---|---|---|
| Cold start TTID | ≤500 ms mid-tier; ≤1 s on 2–3 GB devices | Slow cold start ≥5 s | [Play Console Help](https://support.google.com/googleplay/android-developer/answer/9844486?hl=en-GB) |
| p95 time to first meaningful screen (Home with cached status) | <2 s | — | External review metric; [App startup time](https://developer.android.com/topic/performance/vitals/launch-time) |
| Frame time | P50 ≤8.3 ms @120 Hz; P99 ≤16.6 ms; zero frames >700 ms in Macrobenchmark | Slow >16 ms; frozen >700 ms | [Slow rendering](https://developer.android.com/topic/performance/vitals/render) |
| User-perceived crash rate | <0.55% | 1.09% | [Android vitals](https://developer.android.com/topic/performance/vitals) |
| User-perceived ANR rate | <0.24% | 0.47% | [Android vitals](https://developer.android.com/topic/performance/vitals) |
| Partial wake locks | none >1 h | >5% sessions with >3 h bad | [Play Console Help](https://support.google.com/googleplay/android-developer/answer/9844486?hl=en-GB) |
| Wake-ups | <10/h | >10/h | [Play Console Help](https://support.google.com/googleplay/android-developer/answer/9844486?hl=en-GB) |
| Background network | **0 bytes (no INTERNET permission)** | >50 MB/day | [Play Console Help](https://support.google.com/googleplay/android-developer/answer/9844486?hl=en-GB) |
| Memory (foreground) | <150 MB RSS on 4 GB device | 2.00 GB allowance; 200 MB bitmap | [Android vitals](https://developer.android.com/topic/performance/vitals) |
| Full scan of 100 apps | <60 s on 3 GB device | — | [Hypatia 40 MB ≈ 1,000 ms](https://f-droid.org/en/packages/us.spotco.malwarescanner/) |
| ML inference | <50 ms per app | — | [citedrive](https://www.citedrive.com/en/discovery/a-lightweight-framework-for-android-malware-detection-via-sdae-based-multi-view-static-feature-fusion/) |
| APK size | <25 MB download incl. bundled DBs and model | — | Compose native ≈1.5 MB baseline ([jacobras](https://github.com/jacobras/flutter-vs-native-vs-kmp)) |
| Battery | <3% daily on AV-Comparatives methodology | <8% certification | [AV-Comparatives](https://www.av-comparatives.org/tests/mobile-security-review-2025/) |

Startup plan: Baseline Profiles (~30% code-execution speed-up; Reddit 20% overall cold start, 40% on low/mid-tier) + Startup Profiles (+15–30%) + R8 full mode (Reddit: ANRs −30%) ([Baseline Profiles](https://developer.android.com/topic/performance/baselineprofiles/overview); [Reddit case study](https://android-developers.googleblog.com/2024/12/reddit-improved-app-startup-speed-using-baseline-profiles-r8.html); [Startup Profiles](https://developer.android.com/topic/performance/startupprofiles/dex-layout-optimizations)). Profiles for five journeys: cold start to Home, Scan start, Apps list scroll, Finding card, Critical alert. First-run asset import into Room runs in a WorkManager job with a visible progress state, never on the main thread. `ReportDrawnWhen(status != null)` for TTFD. Low-end startup wins are large and retention-relevant in India ([Josh](https://developer.android.com/stories/apps/josh); [JioSaavn](https://d.android.com/stories/apps/jiosaavn)).

---

## 8. Data, ML and threat-intel plan

### 8.1 Datasets (development side)

| Dataset | Size / span | Use | Source |
|---|---|---|---|
| AndroZoo | >24 M APKs, ~15.74% flagged | Training/holdout corpus; temporal splits | [DOI 10.1145/2901739.2903508](https://www.doi.org/10.1145/2901739.2903508) |
| MalRadar | 4,534 manually verified malware, 2014–2021 | High-quality positives; signature seeds | [DOI 10.1145/3530906](https://unpaywall.org/10.1145%2F3530906) |
| CICMalDroid 2020 | >17,341 samples; adware, banking, SMS malware, riskware, benign | India-relevant banking/SMS subclasses | [UNB CIC](https://www.unb.ca/cic/datasets/maldroid-2020.html) |
| KronoDroid / Troid | 2008–2020; 2019–2023 | Drift evaluation | [arXiv 2507.22772](https://arxiv.org/html/2507.22772v1) |
| LAMDA | ~1 M samples / 12 years | Longitudinal benchmark | [ICLR 2026](https://iclr.cc/media/iclr-2026/Slides/10011850_e9IemFB.pdf) |
| Drebin | 5,560 malware / 123,453 apps | Baseline reproduction only | [NDSS 2014](https://www.ndss-symposium.org/ndss2014/ndss-2014-programme/drebin-effective-and-explainable-detection-android-malware-your-pocket/) |
| Mishra–Soni SMS | 5,971 msgs (638 smishing) | English smishing seed | [Mendeley](https://data.mendeley.com/datasets/f45bkkt8pr/1) |
| AndroZoo repackaging pairs | — | Clone heuristics | [AndroZoo](https://androzoo.uni.lu/repackaging) |
| Exodus Privacy rules | namespace/regex | Bundled tracker signatures | [arXiv 2607.02627](https://arxiv.org/pdf/2607.02627) |

AndroZoo access terms, MalRadar redistribution licences, and Exodus rule licensing for in-APK bundling must be checked before use (unverified in the notes).

### 8.2 Evaluation and labelling

All models are evaluated with TESSERACT's three constraints and reported as AUT(F1) over 24 and 48 months, never as 10-fold CV ([USENIX Security 2019](https://usenix.org/conference/usenixsecurity19/presentation/pendlebury)). Static features only (dynamic features drift more ([arXiv 2507.22772](https://arxiv.org/html/2507.22772v1))). Labelling capacity is the binding constraint: one analyst (~80 objects/day ≈ 1,600/month) prioritised by uncertainty sampling over fresh AndroZoo pulls and lab feeds ([ar5iv 2402.01359](https://ar5iv.labs.arxiv.org/html/2402.01359)). Under local-only there is **no field feedback loop**: "needs review" verdicts stay on the user's phone unless the user chooses to export and share them manually. Pseudo-labelling is not used without the DroidEvolver++ safeguards ([UCL Discovery](https://discovery.ucl.ac.uk/id/eprint/10139216/1/Cavallaro_Investigating%20Labelless%20Drift%20Adaptation%20for%20Malware%20Detection.pdf)).

### 8.3 Smishing corpus and on-device pipeline

Seed with Mishra–Soni; extend in-house with synthetic Hinglish variants and manually collected public scam-warning examples (PIB, bank advisories), labelled by the team. On-device pipeline, all bundled: (1) URL heuristics — shortener list, `.apk` links, IP-literal hosts, punycode, bank-brand look-alike domains against the bundled brand list; (2) lexicon — urgency and lure terms (PAN, KYC, RTO, challan, reward, blocked, arrest) in English and romanised Hindi; (3) a small TF-IDF + linear or distilled transformer model as a LiteRT asset. Target ≥0.95 precision per language before automatic (notification-listener) alerts are enabled; until then share-to-app only.

### 8.4 Threat intel licensing

VirusTotal's public API "must not be used in commercial products or services"; premium is quote-based ([VirusTotal docs](https://docs.virustotal.com/reference/public-vs-premium-api)); Koodous is freemium with no published API price ([AlternativeTo](https://alternativeto.net/software/koodous/about/)). **Neither is called from the app in v1.** On the development side, a licensed feed may be used only if its terms allow redistributing derived hashes inside the APK — this must be confirmed in the contract. Tracker signatures: Exodus. Brand/cert allowlist: compiled from Play listings of Indian banks, UPI apps and government apps and refreshed each release. Play Integrity: optional tier only.

---

## 9. Quality, testing and release plan

### 9.1 Test pyramid

Unit tests (JUnit 5, Turbine) for every engine with golden APK fixtures (benign, repackaged bank clone, SMS stealer, stalkerware, tracker-laden, Private Space-hidden); property tests for the `CheckResult` aggregator. Compose UI tests for each screen state including empty, loading, `unavailable`, `error`, 200% font scale; screenshot tests across light/dark and three Indic locales. Accessibility checks via Espresso/Robolectric `AccessibilityChecks` in CI ([Make apps more accessible](https://developer.android.com/guide/topics/ui/accessibility/apps)). Macrobenchmark: startup (TTID/TTFD, `CompilationMode.Partial`) and scroll (`FrameTimingMetric`) on physical devices only through Firebase Test Lab from GitHub Actions (a development tool; no Firebase SDK ships in the app); dry-run on PRs, full nightly; alert on >5–10% regression over trailing median ([Benchmarking in CI](https://developer.android.com/topic/performance/benchmarking/benchmarking-in-ci)). Device matrix: a Pixel plus at least one 2–4 GB Android 13/14 device common in India. Gate PRs on Compose compiler metrics ([Compose compiler metrics](https://github.com/JetBrains/kotlin/blob/master/plugins/compose/design/compiler-metrics.md)). Production frame telemetry is **not** collected (no SDK); use Play Console vitals, which Android reports system-side without any SDK in the app. Detection regression suite: nightly run against the TESSERACT holdout plus a curated India sample set; FP suite of the top-500 Indian Play apps with the target of zero high-severity FPs.

**Security testing.** OWASP MASVS as the requirement set and MASTG as the test procedure for each release (storage, crypto for export, platform interaction, code quality, resilience); the "no network" claim is itself a MASVS-NETWORK test case (verify no INTERNET permission in the merged manifest and no socket use in a dynamic run). An external security assessment before v1.0 launch. Written **abuse cases** reviewed each release: false stalkerware accusation against a legitimate family app; coercive use of the permission history by a controlling partner; malicious "cleaner" apps imitating our UI and asking for OTPs; high-severity false positives on popular Indian banking apps; a bundled signature flagging a system app on an OEM build.

### 9.2 Play Console tracks and declarations

Internal (daily) → closed testing (≥100 testers incl. India low-end devices, 2 weeks per milestone) → open testing (v0.9) → production staged rollout 5% → 20% → 50% → 100% with vitals gates. A separate **data-only release cadence** (fortnightly) updates bundled databases with no code change. Declarations: QUERY_ALL_PACKAGES Permissions Declaration Form — justification: "antivirus/app privacy audit is the core user-facing purpose; the app must evaluate every installed package including unknown sideloaded ones, so `<queries>` filtering cannot work; the inventory is processed on-device only and the app holds no INTERNET permission" — plus a demo video showing inventory → scan → finding card ([Play Help 10158779](https://support.google.com/googleplay/android-developer/answer/10158779?hl=en)). NotificationListenerService prominent disclosure screen (v1.0). Data Safety form: "No data collected, no data shared" for all categories — kept true by the absence of INTERNET. Budget 2–4 weeks review buffer for any release that changes permission usage.

### 9.3 Versioning

`MAJOR.MINOR.PATCH` with `versionCode = MAJOR*10000 + MINOR*100 + PATCH`. Bundled databases and model carry independent versions (`sig-YYYY.MM.N`, `trk-YYYY.MM.N`, `model-vN-trainwindow`) recorded in `manifest.json` and shown in Settings and History. Minimum SDK 26; target SDK 36.

### 9.4 Release checklist

Vitals in last 28 days under internal budgets; Macrobenchmark medians within tolerance; **merged manifest contains no `INTERNET` or `ACCESS_NETWORK_STATE` permission (CI assertion)**; no network libraries in the dependency report; `zipalign -c -P 16` passes; R8 full mode on, mapping uploaded; Baseline/Startup Profiles regenerated; `manifest.json` versions bumped and checksums verified; Data Safety form still "no data collected"; declaration forms current; MASTG checklist signed off; abuse-case review done; TalkBack and 200% passes on changed screens; Indic screenshots reviewed; detection regression suite green; FP suite zero new high-severity FPs; release notes in English + Hindi; staged rollout with halt criteria (crash >0.8% or ANR >0.35% at any stage).

---

## 10. Metrics and success criteria

Because the app ships no analytics SDK and has no network, product metrics come from three channels only: Play Console vitals and ratings (collected system-side, no SDK), moderated and closed-beta studies with surveys, and local-only in-app micro-surveys that the user can choose to export. Targets are therefore validated in research cohorts, not telemetry.

### 10.1 HEART

| Dimension | Goal | Signal | Metric / target |
|---|---|---|---|
| Happiness | Users trust and like the app | UMUX-Lite after first scan and after first alert (beta cohort); Play rating | UMUX-Lite ≥75 (r≈.81–.87 with SUS; tracks SUS within ~0.4 points) ([MeasuringU](https://measuringu.com/umux-lite/)); rating ≥4.3 |
| Engagement | Users act on findings | Findings resolved / shown (local counter, exported by consenting beta users) | ≥40% of "Needs attention" items actioned within 7 days |
| Adoption | Install → protected | Onboarding completion; first scan completion (beta cohort) | ≥80% complete ≤3-screen onboarding; ≥70% complete first scan in session 1 |
| Retention | Protection stays on | Play Console D7/D30 | D30 ≥35% |
| Task success | Users understand and fix | Moderated tasks | **≥80% explain a warning correctly; ≥70% complete the Fix unaided** (vs. 6.1% baseline comprehension of system text ([USENIX Sec 2021](https://www.usenix.org/conference/usenixsecurity21/presentation/shen-bingyu))); difficulty ≤2.5/7 |

### 10.2 Vitals thresholds

Internal thresholds at half of Play's: crash <0.55%, ANR <0.24%; zero sessions with wake locks >3 h; **background network must read 0** in vitals; p95 time-to-first-meaningful-screen <2 s in Macrobenchmark on the low-tier reference device; trailing 28 days with the 7-day "emerging issues" alert wired to on-call ([Android vitals](https://developer.android.com/topic/performance/vitals)).

### 10.3 Detection KPIs

Lab: ≥99% protection on the lab's reference set is the certification bar ([AV-Comparatives](https://www.av-comparatives.org/tests/mobile-security-review-2025/)); for an offline product the realistic internal targets are ≥99% on samples older than the bundled database date and ≥85% on the real-time set via ML triage, with the gap published honestly; ≤10 FP; **high-severity false-positive rate <5%** on the top-500 Indian apps and zero on the top-100 banking/UPI apps; battery <3%. Stalkerware test set ≥95% (vs. Play Protect 53% ([EFF](https://www.eff.org/deeplinks/2025/11/eff-teams-av-comparatives-test-android-stalkerware-detection-major-antivirus-apps))). ML: AUT(F1, 24m) ≥0.75 on the TESSERACT-constrained holdout; rejection rate ≤15%; monthly F1 drop trigger >5 points. Smishing: precision ≥0.95, recall ≥0.85 per language. Sideload triage: ≥90% of curated India banker samples flagged. Label cross-check: bundled snapshot covers ≥80% of installed apps in the beta cohort.

### 10.4 UMUX-Lite protocol

Two items, 5-point scale, shown to beta participants after first scan and after each critical alert resolution; stored locally and exported with consent; SUS in moderated studies only ([MeasuringU](https://measuringu.com/?p=28615)).

---

## 11. Risks and open questions

**Risks created by the local-only constraint.** *Signature freshness:* the database ages with the user's update cadence; zero-day samples that cloud products catch in hours will be missed by signatures — the ML triage and permission rules are the only mitigation, and lab certification on real-time sets may not be achievable; the UI must never imply otherwise. *No field feedback:* drift cannot be observed from the fleet, and "needs review" samples never reach the labelling queue unless users export them manually; the training distribution will lag. *Data Safety coverage:* only apps in the bundled snapshot can be cross-checked; others show `unavailable`. *No Play Protect signal:* without Play Integrity the app cannot tell whether Play Protect is on or whether a screen-controlling app is installed; it can only guide the user to check. *No product telemetry:* HEART metrics rest on beta cohorts and Play Console data, so sample sizes are small. *LiteRT runtime delivery:* LiteRT-in-Play-services may add transitive permissions; bundling the runtime grows the APK. *Play Billing:* confirm it needs no INTERNET permission in our process; if it does, billing is restricted to Play Store-mediated flows or the owner must reconsider.

**Research gaps flagged in the notes.** No Indian-language smishing dataset exists; the corpus must be built and English-to-Hinglish transfer is unproven. No study of risk-score visualisation exists — the external review's "no unexplained giant score" is adopted, with a numeric drill-down as an A/B candidate. No study of the Android 12+ Privacy Dashboard's behavioural effect was found. No precision/recall study of Exodus signatures exists. Hypatia's detection rate is untested. MaMaDroid's time-aware numbers are contested. The 3–6 person MVP team estimate is an inference. No SHA-256 MB/s or dex-parsing throughput benchmarks on Android exist, so scan budgets need device measurement. No peer-reviewed study of SIM-swap or digital-arrest fraud in India exists.

**Platform and policy risks.** Developer verification (Sept 2026 in four countries, 2027+ globally; India date unknown) will shrink the sideload channel behind M5. Google could make the India Play Protect pilot default-on everywhere. Play enforcement on QUERY_ALL_PACKAGES could tighten; the no-INTERNET posture is the strongest available justification. The Compose Foundation pausable-composition default flipped in 1.10.6 — pin and verify. Polymorphic warnings may make genuine OS warnings easier to imitate; the fixed chrome mitigates but does not eliminate this.

**Product risks.** "Play Protect is enough" is mainstream guidance; positioning must lead with zero network access and what Play Protect does not do. Users perceive battery drain labs cannot measure; the in-app battery line and scan-on-charge defaults are mitigations to validate. Transparency without control reduces engagement; every card carries a Fix. Notification-listener smishing on Android 15 will not see OTP content — acceptable, but the disclosure must say so. DPDP core rules land ~May 2027; even with no transmission, local-storage safeguards and the itemised notice must be in place before v1.0.

**Open questions for the team.** Will the owner permit the optional network tier later, and under what consent model? What fortnightly data-release cadence is operationally sustainable? Which licensed feed, if any, permits in-APK redistribution of hashes? Should the notification-listener smishing path ship in v1.0 or wait for ≥0.95 Hinglish precision? Is a scam-call layer feasible without CallScreeningService role conflicts and without network (not covered by the notes; needs a spike)?

---

## 12. References

Academic and technical
- Arp et al., Drebin, NDSS 2014 — https://www.ndss-symposium.org/ndss2014/ndss-2014-programme/drebin-effective-and-explainable-detection-android-malware-your-pocket/ ; https://mlsec.tu-berlin.de/docs/2014-ndss.pdf
- Onwuzurike et al., MaMaDroid, ACM TOPS 2019 — https://arxiv.org/pdf/1711.07477
- Xu et al., DroidEvolver, EuroS&P 2019 — https://ink.library.smu.edu.sg/sis_research/4525
- Kan et al., Investigating Labelless Drift Adaptation, AISec 2021 — https://discovery.ucl.ac.uk/id/eprint/10139216/1/Cavallaro_Investigating%20Labelless%20Drift%20Adaptation%20for%20Malware%20Detection.pdf
- Pendlebury et al., TESSERACT, USENIX Security 2019 — https://usenix.org/conference/usenixsecurity19/presentation/pendlebury ; https://arxiv.org/pdf/1807.07838
- Kan et al., TESSERACT extended, arXiv 2402.01359 — https://arxiv.org/abs/2402.01359 ; https://ar5iv.labs.arxiv.org/html/2402.01359
- Sabbah et al., Concept Drift in ML-Based Android Malware Detection, arXiv 2507.22772 — https://arxiv.org/html/2507.22772v1
- Molina-Coronado et al., arXiv 2309.09807 — https://arxiv.org/abs/2309.09807?context=cs
- Haque et al., LAMDA, ICLR 2026 — https://iclr.cc/media/iclr-2026/Slides/10011850_e9IemFB.pdf
- MicroNet-SE, Information 2026, DOI 10.3390/info17070643 — https://www.citedrive.com/en/discovery/a-lightweight-framework-for-android-malware-detection-via-sdae-based-multi-view-static-feature-fusion/
- MDPI Future Internet 17(12):532 — https://www.mdpi.com/1999-5903/17/12/532/htm
- Allix et al., AndroZoo, MSR 2016, DOI 10.1145/2901739.2903508 — https://www.doi.org/10.1145/2901739.2903508
- Wang et al., MalRadar, SIGMETRICS 2022, DOI 10.1145/3530906 — https://unpaywall.org/10.1145%2F3530906
- CICMalDroid 2020 — https://www.unb.ca/cic/datasets/maldroid-2020.html
- Li, Bissyandé, Klein, Rebooting Research on Repackaged Apps — https://arxiv.org/pdf/1811.08520v1.pdf ; https://androzoo.uni.lu/repackaging
- Razaghpanah et al., Apps, Trackers, Privacy, and Regulators, NDSS 2018 — https://people.cs.umass.edu/~phillipa/papers/ndss18.pdf
- Ren et al., ReCon, MobiSys 2016 — https://recon.meddle.mobi/details.html ; independent re-evaluation arXiv 2112.12346 — https://arxiv.org/pdf/2112.12346
- Exodus Privacy signatures (arXiv 2607.02627) — https://arxiv.org/pdf/2607.02627 ; Yale Privacy Lab study — https://www.research-live.com/article/news/majority-of-android-apps-have-hidden-trackers/id/5031202
- Prange et al., SOUPS 2024 — https://www.usenix.org/conference/soups2024/presentation/prange
- Winterhalter et al., PermWatch, SOUPS 2025 poster — https://www.usenix.org/system/files/soups2025_poster26_abstract-winterhalter-permwatch.pdf
- Bonné et al., SOUPS 2017 — https://usenix.org/conference/soups2017/technical-sessions/presentation/bonne
- Shen et al., USENIX Security 2021 — https://www.usenix.org/conference/usenixsecurity21/presentation/shen-bingyu
- Baalous & Poet, Glasgow — https://eprints.gla.ac.uk/234950
- Felt et al., SOUPS 2012 (Berkeley BLUES summary) — https://blues.cs.berkeley.edu/?p=85
- Vance et al., SOUPS 2019 — https://usenix.org/conference/soups2019/presentation/vance
- Anderson et al., CHI 2015 — https://scholarsarchive.byu.edu/facpub/9306
- Vance et al., CHI 2017 — https://scholarsarchive.byu.edu/facpub/9293
- Vance et al., MIS Quarterly 2018 — https://aisel.aisnet.org/misq/vol42/iss2/3
- Gates et al., IEEE TDSC (summary) — https://campustechnology.com/articles/2014/10/30/for-mobile-users-positive-safety-messages-more-effective-than-security-warnings.aspx
- Moore et al., CERIAS 2016 — https://www.cerias.purdue.edu/assets/symposium/2016-posters/CB1-B18.pdf
- Momenzadeh et al., DOI 10.1108/ICS-11-2020-0182 — https://emerald.com/insight/content/doi/10.1108/ICS-11-2020-0182/full/html
- Bemmann et al., MobileHCI 2022 — https://www.medien.ifi.lmu.de/pubdb/publications/pub/bemmann2022mobilehci/bemmann2022mobilehci.pdf
- Play Store privacy transparency channels, arXiv 2511.13576 — https://arxiv.org/pdf/2511.13576
- Disclosure Divergence, PoPETs 2026 — https://petsymposium.org/popets/2026/popets-2026-0117.php
- Aljedaani, IJACSA 17(5) — https://thesai.org/Downloads/Volume17No5/Paper_17-An_Empirical_Analysis_of_Google_Play_Data_Safety_Disclosures.pdf
- Mozilla Data Safety audit (via The Hacker News) — https://thehackernews.com/2023/02/majority-of-android-apps-on-google-play.html?m=1
- Mishra & Soni SMS dataset — https://data.mendeley.com/datasets/f45bkkt8pr/1 ; GWU thesis — https://scholarspace.library.gwu.edu/concern/gw_etds/9880vr75m ; IJS 2023 — https://www.ijs.uobaghdad.edu.iq/index.php/eijs/article/view/8119
- Betrayed by the Guardian, arXiv 2012.06502 — https://arxiv.org/pdf/2012.06502
- Piepenbrock et al. 2014 (display polarity) — https://docserv.uni-duesseldorf.de/servlets/DerivateServlet/Derivate-31413
- Viget skeleton screens study — https://www.viget.com/articles/a-bone-to-pick-with-skeleton-screens
- Lee, Perceived User Reachability (thumb zone review) — https://ira.lib.polyu.edu.hk/bitstream/10397/116791/1/Lee_Perceived_User_Reachability.pdf
- UMUX-Lite: MeasuringU — https://measuringu.com/umux-lite/ ; https://measuringu.com/?p=28615
- jacobras native/KMP/Flutter benchmark — https://github.com/jacobras/flutter-vs-native-vs-kmp

Labs, vendors, press
- AV-Comparatives Mobile Security Review 2025 — https://www.av-comparatives.org/tests/mobile-security-review-2025/
- AV-TEST 2H-2025 endurance test — https://www.av-test.org/en/news/endurance-test-security-apps-for-4-billion-android-devices/
- EFF + AV-Comparatives stalkerware test — https://www.eff.org/deeplinks/2025/11/eff-teams-av-comparatives-test-android-stalkerware-detection-major-antivirus-apps
- Bitdefender India — https://www.bitdefender.com/en-in/consumer/mobile-security-android
- Norton India — https://buy-static.norton.com/norton/ps/ad/pages/in/in_en_nort_pla.html
- Unstar review aggregation — https://unstar.app/hi/blog/norton-360-mcafee-bitdefender-avast-lookout-mobile-security-apps-ranked-2026
- DealsMagnet / Techjockey India pricing — https://www.dealsmagnet.com/deal/bitdefender-1-device1-year-mobile-security-android-16hnIidO ; https://techjockey.com/category/antivirus-software/free
- TechCrunch, Google scam protection in India (Nov 2025) — https://techcrunch.com/2025/11/20/google-steps-up-ai-scam-protection-in-india-but-gaps-remain
- Android Authority, Pixel Scam Detection languages — https://androidauthority.com/pixel-scam-detection-google-messages-global-3711361
- 9to5Google, India sideload blocking pilot — https://9to5google.com/2024/10/03/google-blocking-sideloaded-apps-india/
- Reclaim The Net, sideload criticism — https://reclaimthenet.org/sideloading-under-fire-googles-new-move-to-block-apps-raises-eyebrows
- Infosecurity Magazine, FatBoyPanel — https://www.infosecurity-magazine.com/news/mobile-malware-indian-banks/
- The Hacker News, fake bank apps (Nov 2023) — https://thehackernews.com/2023/11/malicious-apps-disguised-as-banks-and.html
- Cyble, RTO phishing — https://cyble.com/blog/regional-transport-office-phishing-scam-targets-android-users-in-india/
- Scroll, cyber-fraud complaints — https://scroll.in/latest/1080247/over-38-lakh-cyber-fraud-complaints-since-2021-most-from-up-maharashtra-centre
- Business Standard, UPI fraud survey — https://www.business-standard.com/finance/news/upi-transaction-fraud-india-survey-one-in-five-users-hit-localcircles-125062601141_1.html
- Business Today, digital arrest — https://www.businesstoday.in/amp/tech-today/story/from-digital-arrest-to-upi-traps-inside-indias-rising-digital-payment-scams-504266-2025-11-29
- Meghalaya Rural Bank digest (RBI fraud figure) — https://megrb.bank.in/public/assets/docs/Cybersecurity%20Digest%20[Vol%20I%20issue%206].pdf
- Razorpay, reporting channels — https://razorpay.com/learn/bank-frauds-in-india/
- IT Voice / Securelist, stalkerware in India — https://www.itvoice.in/kaspersky-over-2300-indian-devices-hit-by-stalkerware-as-india-reports-highest-digital-abuse-burden-in-apac ; https://securelist.com/stateofstalkerware2023/112135
- Schneier blog (habituation discussion) — https://www.schneier.com/blog/archives/2015/03/how_we_become_h.html

Platform, policy, regulation
- Play Help, QUERY_ALL_PACKAGES — https://support.google.com/googleplay/android-developer/answer/10158779?hl=en ; XDA — https://www.xda-developers.com/google-is-restricting-which-apps-can-see-the-other-installed-apps-on-your-device/?mid=1
- Play Help, VpnService — https://support.google.com/googleplay/android-developer/answer/12564964?hl=en
- Play Help, AccessibilityService — https://support.google.com/googleplay/android-developer/answer/10964491?hl=en ; policy preview — https://support.google.com/googleplay/android-developer/answer/16585319
- Android 11 storage — https://developer.android.com/about/versions/11/privacy/storage
- Android 14 FGS types — https://developer.android.com/about/versions/14/changes/fgs-types-required?hl=de
- Android 15 behaviour changes — https://developer.android.com/about/versions/15/behavior-changes-all
- Android 15 restricted settings — https://androidauthority.com/android-15-restricted-settings-sideloading-3481098
- Android 16 in-call protections — https://www.androidauthority.com/android-16-phone-call-protections-3526068
- Android 16 Advanced Protection — https://www.androidauthority.com/android-16-advanced-protection-mode-security-features-apk-teardown-3545203/
- Android 16 behaviour changes — https://developer.android.com/about/versions/16/behavior-changes-16
- FGS timeout / changes — https://developer.android.com/develop/background-work/services/fgs/timeout ; https://developer.android.com/develop/background-work/services/fgs/changes
- Play Protect client protections — https://developers.google.com/android/play-protect/client-protections
- Play Integrity verdicts — https://developer.android.com/google/play/integrity/verdicts ; SafetyNet deprecation — https://developer.android.com/training/safetynet/attestation
- Developer verification — https://android-developers.googleblog.com/2025/08/elevating-android-security.html ; https://www.androidauthority.com/android-sideloading-changes-timeline-3679204/
- 16 KB page sizes — https://developer.android.com/guide/practices/page-sizes
- DPDP Rules 2025 — https://www.mondaq.com/india/data-protection/1708164/digital-personal-data-protection-rules-2025-notified ; https://www.scconline.com/blog/post/2025/12/26/digital-personal-data-protection-rules-2025-key-highlights/ ; https://www.lawrbit.com/article/digital-personal-data-protection-rules-2025 ; https://www.seqrite.com/blog/?p=9465
- CCPA dark-pattern guidelines — https://www.mondaq.com/article/1844140/ccpas-guidelines-on-dark-patterns-an-overview
- VpnService constraints (Panora Labs) — https://in.linkedin.com/in/ahzaafs ; Cato TLS inspection note — https://support.catonetworks.com/hc/en-us/articles/360007713437

Open source
- Hypatia — https://f-droid.org/en/packages/us.spotco.malwarescanner/ ; https://github.com/Divested-Mobile/Hypatia
- TrackerControl — https://f-droid.org/en/packages/net.kollnig.missioncontrol.fdroid/
- App Manager — https://github.com/MuntashirAkon/AppManager/releases
- TESSERACT framework — https://s2lab.cs.ucl.ac.uk/tesseract
- VirusTotal API terms — https://docs.virustotal.com/reference/public-vs-premium-api ; Koodous — https://alternativeto.net/software/koodous/about/

Engineering and UX guidance
- Compose hero benchmarks — https://developer.android.com/develop/ui/compose/performance/herobenchmark
- Android Developers Blog, Compose Dec 2025 — https://android-developers.googleblog.com/2025/12/whats-new-in-jetpack-compose-december.html
- Strong skipping — https://developer.android.com/develop/ui/compose/performance/stability/strongskipping
- Baseline Profiles — https://developer.android.com/topic/performance/baselineprofiles/overview ; Startup Profiles — https://developer.android.com/topic/performance/startupprofiles/dex-layout-optimizations
- Reddit case study — https://android-developers.googleblog.com/2024/12/reddit-improved-app-startup-speed-using-baseline-profiles-r8.html
- Josh / JioSaavn case studies — https://developer.android.com/stories/apps/josh ; https://d.android.com/stories/apps/jiosaavn
- Android vitals — https://developer.android.com/topic/performance/vitals ; Play Console Help vitals — https://support.google.com/googleplay/android-developer/answer/9844486?hl=en-GB
- Slow rendering — https://developer.android.com/topic/performance/vitals/render ; App startup time — https://developer.android.com/topic/performance/vitals/launch-time
- Benchmarking in CI — https://developer.android.com/topic/performance/benchmarking/benchmarking-in-ci
- Compose compiler metrics — https://github.com/JetBrains/kotlin/blob/master/plugins/compose/design/compiler-metrics.md
- Koin vs Hilt — https://insert-koin.io/docs/intro/koin-vs-hilt
- Room FTS4 vs LIKE — https://proandroiddev.com/scaling-android-search-room-fts4-vs-sql-like-b2a8232cbd12
- AndroidX Security deprecation — https://developer.android.com/jetpack/androidx/releases/security
- App Startup — https://developer.android.com/topic/libraries/app-startup
- Doze and App Standby — https://developer.android.com/training/monitoring-device-state/doze-standby
- LiteRT delegates — https://developers.google.com/edge/litert/performance/delegates ; NNAPI migration — https://developer.android.com/ndk/guides/neuralnetworks/migration-guide
- Google Design, Expressive research — https://design.google/library/expressive-material-design-google-research
- Compose Material3 releases — https://developer.android.com/jetpack/androidx/releases/compose-material3
- Canonical layouts — https://developer.android.com/develop/ui/compose/layouts/adaptive/canonical-layouts
- NN/g hamburger menus — https://www.nngroup.com/articles/hamburger-menus/ ; error messages — https://www.nngroup.com/articles/error-message-guidelines/ ; empty states — https://www.nngroup.com/articles/empty-state-interface-design/
- Android touch targets — https://support.google.com/accessibility/android/answer/7101858?hl=en ; accessibility testing — https://developer.android.com/guide/topics/ui/accessibility/apps
- Android 14 non-linear font scaling (Flutter note) — https://docs.flutter.dev/release/breaking-changes/android-14-nonlinear-text-scaling-migration
- APCA — https://www.w3.org/WAI/GL/task-forces/silver/wiki/Visual_Contrast_of_Text_Subgroup/APCA_model
- Material typography (tall scripts) — https://m1.material.io/style/typography.html ; Google Fonts language support — https://fonts.google.com/knowledge/using_type/language_support_in_fonts
- Google Design, NBU principles — https://design.google/library/connectivity-culture-and-credit
- External roadmap review (internal) — `research_notes/Three Android app roadmaps/external_gpt_roadmaps_review.md`

---

## 13. Implementation plan for v1.0 (local-only)

Single Gradle module `:app` (plus `:baselineprofile` and `:benchmark`), Kotlin 2.x, Compose BOM ≥ 2025.12, Hilt, Room, Proto DataStore, WorkManager, LiteRT. Package root `in.<org>.securitymanager`. Build order below; each step is independently testable.

### 13.1 Manifest permissions (exact)

```xml
<!-- Core: enumerate and inspect installed apps. Declared on Play via the
     Permissions Declaration Form: "Antivirus / app privacy audit is the core
     user-facing purpose. The app must evaluate every installed package,
     including unknown sideloaded ones, so <queries> filtering cannot work.
     The inventory is processed on-device only; the app holds no INTERNET
     permission, so the inventory cannot leave the device." -->
<uses-permission android:name="android.permission.QUERY_ALL_PACKAGES" />

<!-- Notifications for scan results, weekly digest and critical alerts (API 33+). -->
<uses-permission android:name="android.permission.POST_NOTIFICATIONS" />

<!-- User-initiated full scan runs in a typed dataSync foreground service. -->
<uses-permission android:name="android.permission.FOREGROUND_SERVICE" />
<uses-permission android:name="android.permission.FOREGROUND_SERVICE_DATA_SYNC" />

<!-- Permission-usage history ("rarely used app still holds X"). Signature-
     protected; the user grants it in Settings > Usage access. Opt-in. -->
<uses-permission android:name="android.permission.PACKAGE_USAGE_STATS"
    tools:ignore="ProtectedPermissions" />

<!-- Explicitly ABSENT: android.permission.INTERNET,
     android.permission.ACCESS_NETWORK_STATE, READ_SMS, RECEIVE_SMS,
     BIND_ACCESSIBILITY_SERVICE, MANAGE_EXTERNAL_STORAGE, BIND_VPN_SERVICE.
     CI asserts that the merged manifest contains none of these. -->
```

```xml
<!-- Optional smishing path (v1.0, opt-in, prominent disclosure). The permission
     is declared on the service, not as a uses-permission. -->
<service
    android:name=".service.MessageNotificationListener"
    android:exported="true"
    android:permission="android.permission.BIND_NOTIFICATION_LISTENER_SERVICE">
    <intent-filter>
        <action android:name="android.service.notification.NotificationListenerService" />
    </intent-filter>
</service>

<service
    android:name=".service.ScanForegroundService"
    android:exported="false"
    android:foregroundServiceType="dataSync" />

<receiver android:name=".receiver.PackageChangeReceiver" android:exported="true">
    <intent-filter>
        <action android:name="android.intent.action.PACKAGE_ADDED" />
        <action android:name="android.intent.action.PACKAGE_REPLACED" />
        <action android:name="android.intent.action.PACKAGE_REMOVED" />
        <data android:scheme="package" />
    </intent-filter>
</receiver>

<!-- Share target for the smishing check. -->
<activity android:name=".ui.smishing.SmishingShareActivity" android:exported="true">
    <intent-filter>
        <action android:name="android.intent.action.SEND" />
        <category android:name="android.intent.category.DEFAULT" />
        <data android:mimeType="text/plain" />
    </intent-filter>
</activity>
```

Uninstall uses `Intent.ACTION_DELETE` with a `package:` URI (no permission). Deep links use `Settings.ACTION_APPLICATION_DETAILS_SETTINGS`, `ACTION_USAGE_ACCESS_SETTINGS`, `ACTION_NOTIFICATION_LISTENER_SETTINGS`, `ACTION_MANAGE_UNKNOWN_APP_SOURCES`, `ACTION_ACCESSIBILITY_SETTINGS`, `ACTION_MANAGE_OVERLAY_PERMISSION`, `ACTION_SECURITY_SETTINGS`, `ACTION_APP_NOTIFICATION_SETTINGS`; Play Protect has no documented public intent, so open the Play Store app with fallback instructions.

### 13.2 Bundled asset files (`app/src/main/assets/db/` and `assets/ml/`)

| File | Content | Loaded into |
|---|---|---|
| `manifest.json` | `{ version, builtAt, files: [{name, version, sha256, bytes}] }`, signed with the release key's public counterpart embedded in code | `DatabaseVersionEntity` |
| `signatures.json` | `{ hashes: [sha256], packageCertPairs: [{pkg, certSha256, family}], patterns: [{id, hex, family, severity}] }` | `SignatureEntity` |
| `trackers.json` | Exodus-style `[ {id, name, category, codeSignature(regex), networkSignature} ]` | `TrackerSignatureEntity` |
| `scam_rules.json` | Rules: installer categories, abused permissions, weights, severity, explanation keys | `ScamRule` (in-memory, versioned) |
| `brands_in.json` | Indian bank/UPI/RBI/RTO/KYC brand names, aliases (English + Hindi), official package names, signing-cert SHA-256s | `BrandEntity` |
| `stalkerware.json` | Known stalkerware package/cert list + heuristic weights | `StalkerwareSignatureEntity` |
| `smishing_lexicon.json` | Urgency/lure terms (en, hi-Latn), weights; shortener domains; look-alike patterns | `LexiconEntity` |
| `url_heuristics.json` | IP-literal, punycode, `.apk` link, TLD risk weights | in-memory |
| `datasafety_snapshot.json` | `[ {pkg, collected: [...], shared: [...], snapshotDate} ]` for top ~2,000 India apps | `DataSafetyLabelEntity` |
| `permission_explanations.json` | Per-permission scope sentences (en + hi) | `PermissionExplanation` |
| `ml/triage_v1.tflite`, `ml/triage_v1_features.json` | INT8 model + feature spec (vocab of permissions/API strings, thresholds for the rejection band, trainingWindow) | `TriageModel` |

### 13.3 Build order

**Step 1 — Skeleton and design system.** `App.kt` (`@HiltAndroidApp`, App Startup initializer), `MainActivity.kt` (edge-to-edge, `SplashScreen`, `ReportDrawnWhen`), `di/AppModule.kt`, `di/DatabaseModule.kt`, `di/WorkerModule.kt`, `ui/theme/{Color,Type,Shape,Motion,Theme}.kt` (M3, Noto Sans UI font family, 15–16 sp Indic body), `ui/navigation/{Destinations,NavGraph}.kt` (Home · Apps · History · Settings), `ui/components/` (`FindingCard`, `StatusSummary`, `DatabaseVersionLine`, `ScanProgress`, `CategoryChip`, `EmptyState`, `TrustBanner`, `VerifyNoInternetButton`, `ReportButton`).

**Step 2 — Core model.** `model/CheckStatus.kt` (`enum class CheckStatus { SUPPORTED, PASS, ATTENTION, UNAVAILABLE, ERROR }`), `model/Severity.kt` (`INFO, LOW, HIGH, CRITICAL`), `model/HarmCategory.kt` (`PRIVACY, DEVICE, MONEY`), `model/Evidence.kt` (`type, label, value, source`), `model/CheckResult.kt` (`checkId, status, severity, harm, evidence: List<Evidence>, confidence: Float?, timestamp: Instant, fixAction: FixAction?, explanationKey`), `model/FixAction.kt` (sealed: `OpenSettings(intentAction, pkg?)`, `Uninstall(pkg)`, `OpenPlayStore`, `Instructions(key)`), `model/Finding.kt` (card projection), `model/ChangeEvent.kt`.

**Step 3 — Room.** `data/db/AppDatabase.kt` (version 1, FTS4 on app label/findings). Entities and DAOs: `AppEntity` (pkg PK, label, versionCode, installerPkg, installSourceCategory, firstInstall, lastUpdate, certSha256s, isSystem), `AppPermissionSnapshotEntity` (pkg, permission, granted, flags, snapshotAt), `PermissionEventEntity` (pkg, permission, event GRANTED/REVOKED/ADDED/REMOVED, at), `ScanRunEntity` (id, startedAt, finishedAt, trigger MANUAL/SCHEDULED/ON_INSTALL, appsScanned, dbVersion, modelVersion, status), `CheckResultEntity` (id, runId, pkg?, checkId, status, severity, harm, confidence, evidenceJson, timestamp, resolvedAt?), `ChangeEventEntity` (id, kind, pkg?, detailJson, at), `SmishingCheckEntity` (id, textHash, verdict, cuesJson, at), `SignatureEntity`, `TrackerSignatureEntity`, `BrandEntity`, `StalkerwareSignatureEntity`, `LexiconEntity`, `DataSafetyLabelEntity`, `DatabaseVersionEntity` (name, version, builtAt, sha256, importedAt), `AppTrackerEntity` (pkg, trackerId, matchedClass), `AppFts` (FTS4). `data/datastore/SettingsProto` + `SettingsRepository` (scan schedule, listener opt-in, usage opt-in, language, theme, retention days, onboarding done).

**Step 4 — Bundled DB import.** `data/assets/BundledManifest.kt`, `data/assets/BundledDbImporter.kt` (verify SHA-256 and signature, parse with kotlinx.serialization, upsert into Room inside a transaction, write `ChangeEvent(DB_UPDATED)`), `work/BundledDbImportWorker.kt` (runs at first launch and when `BuildConfig.VERSION_CODE` changes; shows progress state on Home until done).

**Step 5 — Engines (pure Kotlin, unit-tested with fixtures).** `engine/inventory/InventoryScanner.kt` (PackageManager → `AppEntity`), `InstallSourceResolver.kt` (`getInstallSourceInfo`, category map: PLAY/OEM_STORE/BROWSER/MESSAGING/FILE_MANAGER/ADB/UNKNOWN), `CertificateExtractor.kt` (`GET_SIGNING_CERTIFICATES`); `engine/signatures/ApkHasher.kt` (chunked SHA-256 of `sourceDir` on `Dispatchers.IO`, cooperative cancellation), `SignatureMatcher.kt`; `engine/dex/DexStringTableReader.kt` (reads `classes*.dex` string/type tables from the APK zip without loading code) and `engine/trackers/TrackerMatcher.kt`; `engine/rules/ScamPermissionRules.kt`, `engine/rules/BrandLookalikeDetector.kt` (label normalisation, alias match, icon pHash optional, cert mismatch), `engine/stalkerware/StalkerwareDetector.kt`; `engine/permissions/PermissionAuditor.kt`, `PermissionExplainer.kt`, `UsageStatsReader.kt`; `engine/smishing/UrlHeuristics.kt`, `LexiconMatcher.kt`, `SmishingClassifier.kt` (LiteRT text model), `SmishingVerdictBuilder.kt`; `engine/ml/FeatureExtractor.kt`, `TriageModel.kt` (LiteRT interpreter, XNNPACK), `RejectionPolicy.kt`; `engine/labels/DataSafetyComparer.kt`; `engine/ossettings/OsSettingsChecker.kt`; `engine/aggregate/StatusAggregator.kt` (CheckResults → Home status + top three findings, deterministic ordering by severity × confidence × recency).

**Step 6 — Repositories.** `data/repo/AppInventoryRepository.kt`, `ScanRepository.kt` (orchestrates engines per app, writes `ScanRunEntity`/`CheckResultEntity`, emits progress `Flow`), `FindingsRepository.kt` (open/resolved, verify-again single check), `PermissionHistoryRepository.kt` (snapshot diff → `PermissionEventEntity` + `ChangeEvent`), `SmishingRepository.kt`, `DatabaseVersionRepository.kt`, `ExportRepository.kt` (AES-GCM, PBKDF2 passphrase, `ACTION_CREATE_DOCUMENT` / `ACTION_OPEN_DOCUMENT`), `SettingsRepository.kt`.

**Step 7 — Workers, services, receivers, notifications.** `work/ScanWorker.kt` (`@HiltWorker`, expedited for on-install, periodic for scheduled; constraints charging + idle), `work/PermissionSnapshotWorker.kt` (daily), `work/DigestWorker.kt` (weekly, idle + charging), `service/ScanForegroundService.kt` (dataSync, checkpoint every 10 apps, `onTimeout` → `stopSelf` + enqueue resume), `receiver/PackageChangeReceiver.kt` (→ `ScanWorker` expedited; → `ChangeEvent`), `service/MessageNotificationListener.kt` (opt-in; extracts text from message-app notifications; never stores raw text beyond the hash; feeds `SmishingRepository`), `notify/NotificationChannels.kt` (CRITICAL high-importance; STATUS low; DIGEST default), `notify/CriticalAlertNotifier.kt` (variant rotation A–D), `notify/DigestNotifier.kt`.

**Step 8 — Screens (each `XxxViewModel` with `UiState` + `Intent`, and `XxxScreen` composable).** `ui/onboarding/{Consent,PermissionExplain,FirstScan}Screen.kt`; `ui/home/HomeScreen.kt`; `ui/scan/{ScanProgress,ScanResults}Screen.kt`; `ui/finding/FindingDetailScreen.kt` (five-section card) and `ui/alert/CriticalAlertScreen.kt`; `ui/apps/{AppsList,AppDetail}Screen.kt`; `ui/permissions/{PermissionManager,PermissionDetail}Screen.kt`; `ui/history/{HistoryScreen,ScansTab,ChangesTab,AlertsTab}.kt`; `ui/smishing/{SmishingShareActivity,SmishingCheckScreen}.kt`; `ui/settings/{Settings,PrivacyData,Databases,ScanSchedule,Export}Screen.kt`; `ui/common/SettingsDeepLinks.kt` (intent builders with fallbacks).

**Step 9 — Profiles, benchmarks, CI.** `:baselineprofile` generator covering the five journeys; `:benchmark` Macrobenchmark startup + Apps scroll; GitHub Actions: unit + Robolectric a11y → Compose compiler metrics gate → dry-run benchmarks → merged-manifest assertion (no INTERNET/ACCESS_NETWORK_STATE/READ_SMS/RECEIVE_SMS/BIND_ACCESSIBILITY_SERVICE) → dependency report assertion (no OkHttp/Retrofit/Ktor/Firebase/analytics artifacts) → `zipalign -c -P 16` → nightly FTL benchmarks and detection regression suite.

**Step 10 — Release prep.** QUERY_ALL_PACKAGES declaration + demo video; notification-listener disclosure copy; Data Safety form "no data collected/shared"; MASTG checklist; abuse-case review; external security assessment; closed-testing cohort with UMUX-Lite and comprehension tasks; staged rollout.
