package org.slopworks.warren.updates

import android.Manifest
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import androidx.core.app.NotificationManagerCompat
import androidx.core.net.toUri
import androidx.work.Constraints
import androidx.work.CoroutineWorker
import androidx.work.ExistingPeriodicWorkPolicy
import androidx.work.NetworkType
import androidx.work.PeriodicWorkRequestBuilder
import androidx.work.WorkManager
import androidx.work.WorkerParameters
import kotlinx.coroutines.CancellationException
import org.slopworks.warren.R
import java.util.concurrent.TimeUnit

internal const val UPDATE_NOTIFICATION = 1001
internal const val UPDATE_NOTIFICATION_CHANNEL = "updates"
internal const val UPDATE_WORK_NAME = "release-updates"
private const val EXTRA_VERSION = "version"

class UpdateWorker(
    context: Context,
    parameters: WorkerParameters,
) : CoroutineWorker(context, parameters) {

    override suspend fun doWork(): Result {
        if (automaticChecks(applicationContext) != true) return Result.success()
        return try {
            val installed = applicationContext.installedVersion()
            val versionCode = applicationContext.installedVersionCode()
            val channel = updateChannel(applicationContext, installed)
            val release = latestRelease(channel, installed, versionCode)
            if (release == null) {
                if (updateChannel(applicationContext, installed) == channel) {
                    cancelUpdateNotification(applicationContext)
                }
                return Result.success()
            }
            if (
                automaticChecks(applicationContext) == true &&
                updateChannel(applicationContext, installed) == channel &&
                skippedVersion(applicationContext) != release.version
            ) {
                notifyUpdate(applicationContext, release)
            }
            Result.success()
        } catch (e: CancellationException) {
            throw e
        } catch (_: Exception) {
            Result.retry()
        }
    }

    companion object {
        fun schedule(context: Context, enabled: Boolean) {
            val work = WorkManager.getInstance(context)
            if (enabled) {
                ensureNotificationChannel(context)
                val request = PeriodicWorkRequestBuilder<UpdateWorker>(1, TimeUnit.DAYS)
                    .setInitialDelay(1, TimeUnit.DAYS)
                    .setConstraints(Constraints.Builder().setRequiredNetworkType(NetworkType.CONNECTED).build())
                    .build()
                work.enqueueUniquePeriodicWork(
                    UPDATE_WORK_NAME,
                    ExistingPeriodicWorkPolicy.KEEP,
                    request,
                )
            } else {
                work.cancelUniqueWork(UPDATE_WORK_NAME)
                cancelUpdateNotification(context)
            }
        }

        fun sync(context: Context) {
            schedule(context, automaticChecks(context) == true)
        }
    }
}

private fun ensureNotificationChannel(context: Context) {
    context.getSystemService(NotificationManager::class.java).createNotificationChannel(
        NotificationChannel(
            UPDATE_NOTIFICATION_CHANNEL,
            context.getString(R.string.warren_ui_updates_channel_notification),
            NotificationManager.IMPORTANCE_DEFAULT,
        ),
    )
}

internal fun notifyUpdate(context: Context, release: Release) {
    ensureNotificationChannel(context)
    if (!context.updateNotificationsEnabled()) return
    if (
        Build.VERSION.SDK_INT >= 33 &&
        context.checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED
    ) {
        return
    }
    val flags = PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
    val downloadIntent = Intent(Intent.ACTION_VIEW, release.downloadUrl.toUri())
        .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
    val downloadPending = PendingIntent.getActivity(context, 0, downloadIntent, flags)
    val skipIntent = Intent(context, SkipUpdateReceiver::class.java).putExtra(EXTRA_VERSION, release.version)
    val skipPending = PendingIntent.getBroadcast(context, 0, skipIntent, flags)

    val notification = Notification.Builder(context, UPDATE_NOTIFICATION_CHANNEL)
        .setSmallIcon(android.R.drawable.stat_sys_download_done)
        .setContentTitle(context.getString(R.string.warren_ui_updates_available, release.version))
        .setContentText(context.getString(R.string.warren_ui_updates_available_detail))
        .setContentIntent(downloadPending)
        .setAutoCancel(true)
        .setOnlyAlertOnce(true)
        .addAction(
            Notification.Action.Builder(
                null,
                context.getString(R.string.warren_ui_updates_notification_update),
                downloadPending,
            ).build(),
        )
        .addAction(
            Notification.Action.Builder(
                null,
                context.getString(R.string.warren_ui_updates_skip),
                skipPending,
            ).build(),
        )
        .build()

    try {
        NotificationManagerCompat.from(context).notify(UPDATE_NOTIFICATION, notification)
    } catch (_: SecurityException) {
    }
}

class SkipUpdateReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        val version = intent.getStringExtra(EXTRA_VERSION) ?: return
        if (!isValidReleaseVersion(version)) return
        setSkippedVersion(context, version)
        context.getSystemService(NotificationManager::class.java).cancel(UPDATE_NOTIFICATION)
    }
}

internal fun cancelUpdateNotification(context: Context) {
    context.getSystemService(NotificationManager::class.java).cancel(UPDATE_NOTIFICATION)
}

internal fun Context.appNotificationsEnabled(): Boolean =
    NotificationManagerCompat.from(this).areNotificationsEnabled()

internal fun Context.updateNotificationsEnabled(): Boolean =
    appNotificationsEnabled() &&
        getSystemService(NotificationManager::class.java)
            .getNotificationChannel(UPDATE_NOTIFICATION_CHANNEL)
            ?.importance != NotificationManager.IMPORTANCE_NONE
