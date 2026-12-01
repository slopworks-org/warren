# Warren for Android

Native Android client for Warren (Android 12+). It routes traffic for your Warren peers over WireGuard and switches to direct LAN links when available, leaving regular internet traffic and DNS on your system connection.

## Install

Download `warren-android.apk` from the [latest release](https://github.com/slopworks-org/warren/releases/latest), install it, and scan an enrollment QR code from your Warren web admin (**Devices → Add device → Warren Android app**).

## Build

Requires the Android SDK, NDK, JDK, and Go versions pinned in [`app/build.gradle.kts`](app/build.gradle.kts).

```sh
./gradlew :app:testDebugUnitTest :app:lintDebug :app:assembleDebug
(cd native && go test -race ./...)
```

Pass `-PwarrenAbis=arm64-v8a` to build a single ABI. For a signed release APK (`./gradlew :app:assembleRelease`), see the signing environment variables in [`app/build.gradle.kts`](app/build.gradle.kts).
