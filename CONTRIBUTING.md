# Contributing

Thanks for your interest in Vigil!

## Getting started

1. Install [XcodeGen](https://github.com/yonaskolb/XcodeGen): `brew install xcodegen`
2. Copy `Config/Local.xcconfig.example` to `Config/Local.xcconfig` and set your own
   bundle ID prefix and Apple Developer team ID.
3. Run `xcodegen generate` and open `Vigil.xcodeproj`.

## Guidelines

- Keep the app free of accounts, analytics and third-party SDKs.
- Code, identifiers and commit messages are in English.
- User-facing strings go through `Localizable.xcstrings` (English source, Turkish translation).
  Add a Turkish translation for every new string, or mark it as needing review.
- Add or update unit tests in `VigilTests` for matching and parsing logic.
- Run the tests before opening a pull request:
  `xcodebuild test -project Vigil.xcodeproj -scheme Vigil -destination 'platform=iOS Simulator,name=iPhone 17'`

## Good first issues

Look for issues labeled `good first issue`. Data sources, widgets and new
languages are especially welcome.
