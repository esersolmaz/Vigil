<p align="center">
  <img src="docs/icon.png" width="128" alt="Vigil icon">
</p>

<h1 align="center">Vigil</h1>

<p align="center">
  <b>A private, on-device vulnerability radar for iPhone.</b><br>
  Know when something you actually use is being exploited — without accounts, servers or tracking.
</p>

<p align="center">
  <a href="LICENSE"><img alt="MIT License" src="https://img.shields.io/badge/license-MIT-blue"></a>
  <a href="https://github.com/esersolmaz/Vigil/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/esersolmaz/Vigil/actions/workflows/ci.yml/badge.svg"></a>
  <img alt="iOS 26+" src="https://img.shields.io/badge/iOS-26%2B-black">
  <img alt="Swift" src="https://img.shields.io/badge/Swift-SwiftUI-orange">
  <img alt="Languages" src="https://img.shields.io/badge/languages-EN%20%7C%20TR-green">
</p>

<p align="center">
  <img src="docs/screenshots/dashboard-light.jpg" width="250" alt="Security dashboard">
  <img src="docs/screenshots/feed-light.jpg" width="250" alt="Vulnerability feed">
  <img src="docs/screenshots/trends-dark.jpg" width="250" alt="Daily CVE trend and products, dark mode">
</p>

## Why

Thousands of CVEs are published every week. Most of them don't matter to you; a few matter a lot.
Vigil filters the firehose down to what is **actively exploited**, **likely to be exploited**
or **affects the products you use** — and tells you when your iPhone needs a security update.

## Features

- **Security dashboard** — one-glance status, counters, a daily CVE chart by severity, your products and the riskiest new entries.
- **CISA KEV alerts** — get notified when a vulnerability is added to the Known Exploited Vulnerabilities catalog.
- **EPSS-aware critical alerts** — "CVSS ≥ 9 *and* EPSS ≥ 3%" instead of every critical CVE (thresholds are adjustable). On a 3-day sample of live data this cut 161 critical CVEs down to fewer than 20.
- **Product matching** — follow vendors/products (e.g. *Apple iOS*, *Google Chrome*, *Microsoft Windows*). Matching uses the CNA-reported affected products, NVD CPE data and KEV — not fragile keyword search. Bursts for one product are grouped into a single notification. *Add Product* searches the official NVD CPE dictionary, so you can pick the exact vendor/product names CVE records use, even for products with no CVE this week. Enter the version you use (e.g. *FortiOS 7.2.5*) and CVEs whose CNA or NVD version ranges exclude it stop alerting; the detail screen shows the listed ranges and whether your version is affected. A product can also follow an inventory package: tap the package, pick its dictionary entry, and the version updates with every import or GitHub sync.
- **Dependency inventory** — import a lockfile or SBOM (`package-lock.json`, `yarn.lock`, `pnpm-lock.yaml`, `requirements.txt`, `poetry.lock`, `uv.lock`, `go.mod`, `Gemfile.lock`, `Cargo.lock`, `composer.lock`, `Package.resolved`, Maven `pom.xml`, `gradle.lockfile`, NuGet `packages.lock.json`, `packages.config`, `.csproj` / `Directory.Packages.props`, CycloneDX or SPDX JSON) — from the Files app or with *Open in Vigil* from the share sheet — and Vigil checks every package version against [OSV.dev](https://osv.dev). You see which packages are vulnerable, the fixed version to upgrade to, and whether the bug is in CISA KEV or has a high EPSS score. New advisories for your packages trigger a notification.
- **Upgrade plan** — for every vulnerable package, the lowest version that closes its known vulnerabilities, most urgent first. The version is looked up in OSV.dev as well, so you are not sent to a release with a vulnerability of its own; jumps that can contain breaking changes and advisories without a fix are marked. Share or copy the list as text; the PDF report includes it.
- **Public exploit badge** — Vigil keeps a local index of the CVEs that have a Metasploit module, an Exploit-DB entry or a Nuclei detection template (about 33,000 CVEs). Rows show an *Exploit* badge, the detail screen links to the modules, and you are notified when attack code appears for a high-scoring or watched CVE that is not in KEV yet, or for an advisory in your inventory. The lists are refreshed twice a day with conditional requests; the 10 MB Exploit-DB list is only downloaded on Wi-Fi.
- **Plain-language explanations** — on iPhones with Apple Intelligence, tap *Explain in plain language* to get a short summary of what a vulnerability lets an attacker do, who is affected and what to do, in the app's language. It runs entirely on the device with Apple's on-device model; nothing is sent to a server.
- **GitHub sync** — add a repository (`owner/repo` or a link); Vigil finds its lockfiles, manifests and SBOMs and checks them again on every refresh. Unchanged files are not downloaded again (ETag). Public repositories need no token; for private ones, a fine-grained read-only token is stored in the device Keychain and sent only to api.github.com.
- **Widgets** — a lock screen widget (circular, inline, rectangular) with your status shield and open count, and home screen widgets for your status and the newest actively exploited vulnerabilities with the iOS update state. Tapping opens the matching screen.
- **Daily digest** — optional: matches for your products and keywords and non-critical inventory advisories arrive together at a time you pick; KEV, critical entries and Apple updates are still notified right away.
- **Triage** — mark a vulnerability as *fixed* or *not affecting you*, or snooze it for 7 or 30 days with a reminder. Closed items drop out of the lists and dashboard counts; swipe a row or use the status section on the detail screen.
- **Patch deadlines** — new vulnerabilities in your products and inventory get a due date: CISA's own date for KEV entries, otherwise a number of days per severity (critical 7, high 30 by default; adjustable, counted from the day Vigil first saw the entry). The dashboard shows what is overdue and what is due within 7 days, reminders arrive the day before and the day after a deadline, and the PDF report lists them. Entries are grouped by product and package, so one update closes all of its CVEs with a tap; you can also pick another date for any entry.
- **Signature reminder** — installed with a free Apple ID, an app stops opening after 7 days. Settings shows how long Vigil's signature is valid; you are reminded two days and one day before it ends, and the dashboard shows a notice.
- **Vendor advisories** — follow the security feeds of Microsoft, Cisco, Fortinet, Palo Alto Networks, Google Chrome, Ivanti and Ubuntu. The *Bulletins* tab lists the last 30 days with severity, CVEs and whether any of them are actively exploited or have public exploit code; new advisories are notified per vendor. Feeds are read every two hours with conditional requests; the 3 MB Microsoft feed only on Wi-Fi.
- **PDF report** — one tap on the dashboard builds an A4 report of the current status, open alerts, inventory findings with fixed versions, high-severity vendor advisories and triage counts, most urgent first. It is created on the device and shared only when you choose to.
- **Saved searches** — save a feed filter with search text, a minimum CVSS score and a period (e.g. *KEV · “fortinet” · last 7 days*) and open it from the Feed's list menu. A saved search can notify you when a new entry matches it; entries another rule already notified are not repeated. Saved searches are included in backups.
- **Notes and backup** — add your own note to any CVE or inventory finding. Export one JSON backup of settings, watched products, statuses, notes and (optionally) the inventory to Files or iCloud Drive, and restore it on a new phone or after reinstalling by opening it with Vigil. The GitHub token is never included.
- **Shortcuts and Siri** — ask *"What's my Vigil status"*, or use the actions in Shortcuts: Get Security Status, Find Vulnerabilities (alerts, KEV, my products, public exploits, critical), Refresh, Scan Inventory, Create Security Report (returns the PDF), Open Vulnerability and Open Vigil Section. Results are CVE entities with score, KEV and exploit fields, so they can feed automations.
- **Apple security updates** — tracks Apple's security releases, shows fixed CVE counts and "may have been exploited" notes, and warns when your iOS version is behind.
- **Private by design** — no account, no backend, no analytics, no third-party SDKs. Everything is fetched from public feeds and stored on the device. The only data that leaves the phone is the package names and versions of an imported inventory, sent to OSV.dev to look up advisories; the files themselves are never uploaded. Synced repositories are read from the GitHub API; nothing is written to them.
- **Background checks & local notifications**, light/dark mode, Liquid Glass UI, English and Turkish.

## Data sources

| Source | Used for |
|---|---|
| [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) | Actively exploited vulnerabilities |
| [NVD CVE API 2.0](https://nvd.nist.gov/developers/vulnerabilities) | New CVEs, CVSS, CNA affected products, CPE |
| [NVD Products API 2.0](https://nvd.nist.gov/developers/products) | CPE dictionary search when adding a product (only the typed term is sent) |
| [FIRST EPSS](https://www.first.org/epss/) | Exploitation probability (30 days) |
| [OSV.dev](https://osv.dev) | Advisories for imported packages (GitHub, PyPI, Go, RustSec and more) |
| [GitHub REST API](https://docs.github.com/rest) | Inventory files from repositories you add (optional) |
| [Metasploit](https://github.com/rapid7/metasploit-framework), [Exploit-DB](https://gitlab.com/exploit-database/exploitdb), [Nuclei templates](https://github.com/projectdiscovery/nuclei-templates) | Which CVEs have public exploit or detection code |
| Vendor feeds: [Microsoft MSRC](https://msrc.microsoft.com/update-guide), [Cisco PSIRT](https://sec.cloudapps.cisco.com/security/center/publicationListing.x), [Fortinet PSIRT](https://www.fortiguard.com/psirt), [Palo Alto Networks](https://security.paloaltonetworks.com), [Chrome Releases](https://chromereleases.googleblog.com), [Ivanti](https://www.ivanti.com/blog/topics/security-advisory), [Ubuntu USN](https://ubuntu.com/security/notices) | Vendor security advisories (optional, per vendor) |
| [Apple security releases](https://support.apple.com/en-us/100100) | Apple OS security updates |

*This product uses the NVD API but is not endorsed or certified by the NVD.*
EPSS data is provided by [FIRST](https://www.first.org/epss/).

## Install (build from source)

Requirements: a Mac with **Xcode 26+**, an iPhone on **iOS 26+**, and a free or paid Apple ID.

```bash
brew install xcodegen
git clone https://github.com/esersolmaz/Vigil.git
cd Vigil
cp Config/Local.xcconfig.example Config/Local.xcconfig   # set your bundle ID prefix and team ID
xcodegen generate
open Vigil.xcodeproj
```

Select your iPhone and press **Run**. On first launch, trust your developer profile in
*Settings › General › VPN & Device Management*.

> With a free Apple ID, apps signed by Xcode expire after 7 days. Connect your iPhone and run `scripts/install-on-iphone.command` (or double-click it in Finder) to renew the signature for another 7 days and reinstall; app data is kept.

## How alerts work

- Each entry is notified **once**; only entries from the last 3 days can trigger a notification.
- The first refresh after installing is silent, so you are not flooded with existing entries.
- iOS decides when background refresh runs (typically a few times a day). Keep *Background App Refresh* on.
  Alerts are therefore **not real-time**.

## Project structure

```
Vigil/Sources
├── VigilApp.swift          # app entry, background task
├── FeedService.swift       # KEV, NVD, EPSS and Apple clients/parsers
├── Models.swift            # data model, product matching, alert rules
├── Store.swift             # refresh pipeline, persistence, alert de-duplication
├── Notifier.swift          # local notifications, grouping
├── Dashboard.swift         # dashboard screen and chart
├── Views.swift             # feed, detail, Apple and settings screens
├── Inventory.swift         # inventory model, lockfile/SBOM parsers, versions, CVSS
├── OSV.swift               # OSV.dev client and advisory model
├── MoreParsers.swift       # yarn.lock, pnpm-lock.yaml and pom.xml parsers
├── PythonGradleParsers.swift # poetry.lock, uv.lock and gradle.lockfile parsers
├── NuGetParsers.swift      # packages.lock.json, packages.config and MSBuild project parsers
├── Vendors.swift           # vendor advisory feeds: RSS/Atom reader, per-vendor parsing, store
├── VendorViews.swift       # Bulletins tab vendor list, advisory detail, settings
├── Report.swift            # report snapshot, ordering and paginated PDF rendering
├── ReportViews.swift       # report page blocks, options and preview sheet
├── Intents.swift           # App Intents, CVE entity and Siri phrases
├── CPESearch.swift         # NVD CPE dictionary search, grouping by vendor/product
├── ProductVersions.swift   # CNA/CPE version ranges and the affected check for a watched version
├── InventoryLinks.swift    # products that follow an inventory package's version, track sheet
├── Notes.swift             # notes on CVEs and findings: model, store, note section
├── Deadlines.swift         # patch deadlines: rules, tracked entries, reminder planning
├── DeadlineViews.swift     # deadline card, list, detail and settings sections
├── Signing.swift           # signature expiry: profile reading, reminders, settings and card
├── SavedSearches.swift     # saved feed searches: model, store, editor, notifications
├── Backup.swift            # JSON backup: export, restore with merge, open-in restore sheet
├── InventoryStore.swift    # inventory persistence, scanning, finding grouping
├── UpgradePlan.swift       # lowest version that closes a package's vulnerabilities, checked with OSV.dev
├── UpgradePlanViews.swift  # upgrade plan list and detail
├── InventoryViews.swift    # inventory screens and dashboard card
├── GitHub.swift            # GitHub repository sync: file discovery, conditional fetches, Keychain token
├── GitHubViews.swift       # add-from-GitHub sheet, token screen, sync status
├── Digest.swift            # daily digest queue and scheduled notification
├── WidgetBridge.swift      # writes the widget snapshot to the App Group
├── Exploits.swift          # Metasploit / Exploit-DB / Nuclei index: download, parsers, cache
├── ExploitViews.swift      # exploit badge, detail section, settings
├── Explain.swift           # on-device plain-language explanations (Foundation Models)
├── Triage.swift            # fixed / not affected / snooze state, reminders, row actions
└── Theme.swift             # colors, glass cards, background
Shared/WidgetSnapshot.swift  # summary shared between the app and its widgets
VigilWidget/                # lock screen and home screen widgets (WidgetKit)
VigilTests/                 # unit tests for matching, rules, parsers, CVSS, digest, exploits
```

## Roadmap

- [x] Import an inventory (lockfiles, CycloneDX/SPDX SBOMs) and check it against OSV.dev
- [x] Sync inventory files from GitHub repositories
- [x] `yarn.lock`, `pnpm-lock.yaml` and `pom.xml`; "Open in Vigil" from the share sheet
- [x] More inventory formats: `poetry.lock`, `uv.lock`, `gradle.lockfile`
- [x] NuGet: `packages.lock.json`, `packages.config`, `.csproj`, central package management
- [x] Public exploit badge (Metasploit, Exploit-DB, Nuclei)
- [x] Vendor advisories (Microsoft, Cisco, Fortinet, Palo Alto Networks, Chrome, Ivanti, Ubuntu)
- [x] Home Screen and Lock Screen widgets, daily digest
- [x] Shareable PDF report
- [x] Shortcuts and Siri actions
- [ ] Optional self-hosted notifier (ntfy / Telegram) for near real-time alerts
- [ ] TestFlight build

## Contributing

Contributions are welcome — see [CONTRIBUTING.md](CONTRIBUTING.md). For security issues, see [SECURITY.md](SECURITY.md).

## License

[MIT](LICENSE)
