# Per-app policy storage

The Standard APK stores one private file at `noBackupFilesDir/per_app_routing.json`.
The original schema introduced by commit `28c3e63` is still written without a version field.

```json
{"mode":"allow","packages":["com.example.app"],"includeRoot":false,"allUsers":true}
```

The required mode is `all`, `allow` or `exclude`. Only `all` accepts an empty array.
Both filtered modes need at least one package. An array contains at most 4096 names.
The two optional booleans default to false and true respectively. Standard VPN
routing follows Android's user scope. The KSU daemon controls its own policy
through the management API and does not read this file.

A confirmed absent file means all-app routing. An inaccessible file blocks new VPN
setup until it can be read. Invalid UTF-8, malformed JSON, unknown fields or
versions, and inconsistent modes leave the file untouched and block new VPN
setup. The UI can retry or explicitly confirm resetting a damaged file.
No automatic migration reads another application's rules or preferences.
