package org.slopworks.warren.updates

import android.content.Context
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.os.Build

private fun Context.appPackageInfo(): PackageInfo = if (Build.VERSION.SDK_INT >= 33) {
    packageManager.getPackageInfo(packageName, PackageManager.PackageInfoFlags.of(0))
} else {
    @Suppress("DEPRECATION")
    packageManager.getPackageInfo(packageName, 0)
}

internal fun Context.installedVersion(): String =
    appPackageInfo().versionName ?: "0.0.0"

internal fun Context.installedVersionCode(): Long =
    appPackageInfo().longVersionCode
