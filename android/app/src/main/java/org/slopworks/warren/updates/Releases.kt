package org.slopworks.warren.updates

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.runInterruptible
import org.json.JSONObject
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.io.InputStream
import java.net.HttpURLConnection
import java.net.URI

enum class UpdateChannel(val wireName: String) {
    RELEASE("release"),
    MAIN("main"),
    ;

    companion object {
        fun parse(value: String?): UpdateChannel? = entries.firstOrNull { it.wireName == value }
    }
}

data class Release(val version: String, val downloadUrl: String)

internal data class MainVersion(val base: Triple<Long, Long, Long>, val revision: Long, val sha: String)

internal data class MainManifest(val version: String, val tag: String, val commit: String?)

internal const val REPOSITORY = "https://github.com/slopworks-org/warren"
internal const val API_BASE = "https://api.github.com/repos/slopworks-org/warren"
internal const val APK_ASSET = "warren-android.apk"
internal const val MAIN_CHANNEL_MANIFEST_URL = "$REPOSITORY/releases/download/channel-main/channel.kv"

private const val TIMEOUT_MS = 15_000
private const val MAX_REDIRECTS = 5
private const val MANIFEST_MAX_BYTES = 65_536
private const val RELEASE_JSON_MAX_BYTES = 1_048_576
private val UNIQUE_MANIFEST_KEYS = setOf("version", "tag", "commit")

private fun parseDecimal(part: String): Long? {
    if (part.isEmpty()) return null
    if (part.length > 1 && part[0] == '0') return null
    if (!part.all { it in '0'..'9' }) return null
    return part.toLongOrNull()
}

private fun isValidSha(sha: String): Boolean =
    sha.length in 7..40 && sha.all { it in '0'..'9' || it in 'a'..'f' }

private fun isValidKvKey(key: String): Boolean =
    key.isNotEmpty() && key.all { it in 'A'..'Z' || it in 'a'..'z' || it in '0'..'9' || it == '_' }

internal fun parseVersion(value: String): Triple<Long, Long, Long>? {
    val parts = value.split('.')
    if (parts.size != 3) return null
    val major = parseDecimal(parts[0]) ?: return null
    val minor = parseDecimal(parts[1]) ?: return null
    val patch = parseDecimal(parts[2]) ?: return null
    return Triple(major, minor, patch)
}

internal fun parseMainVersion(value: String): MainVersion? {
    val mainIndex = value.indexOf("-main.")
    if (mainIndex < 0) return null
    val base = parseVersion(value.substring(0, mainIndex)) ?: return null
    val suffix = value.substring(mainIndex + "-main.".length)
    val shaIndex = suffix.indexOf(".g")
    if (shaIndex < 0) return null
    val revision = parseDecimal(suffix.substring(0, shaIndex)) ?: return null
    if (revision < 1L) return null
    val sha = suffix.substring(shaIndex + 2)
    if (!isValidSha(sha)) return null
    return MainVersion(base, revision, sha)
}

internal fun isValidReleaseVersion(value: String): Boolean =
    parseVersion(value) != null || parseMainVersion(value) != null

internal fun defaultChannelFor(installed: String): UpdateChannel =
    if (parseMainVersion(installed) != null) UpdateChannel.MAIN else UpdateChannel.RELEASE

internal fun parseMainManifest(text: String): MainManifest? {
    val values = HashMap<String, String>()
    for (rawLine in text.lineSequence()) {
        val line = rawLine.trimEnd('\r')
        if (line.isBlank() || line.startsWith('#')) continue
        val eq = line.indexOf('=')
        if (eq < 0) return null
        val key = line.substring(0, eq).trim()
        if (!isValidKvKey(key)) return null
        if (key in UNIQUE_MANIFEST_KEYS && key in values) return null
        values[key] = line.substring(eq + 1).trim()
    }
    val version = values["version"] ?: return null
    val parsed = parseMainVersion(version) ?: return null
    val tag = values["tag"] ?: return null
    if (tag != "main-${parsed.revision}-g${parsed.sha}") return null
    val commit = values["commit"]
    if (commit != null && (!isValidSha(commit) || !commit.startsWith(parsed.sha))) return null
    return MainManifest(version, tag, commit)
}

private fun parsePrereleaseBase(value: String): Triple<Long, Long, Long>? {
    val dash = value.indexOf('-')
    if (dash <= 0 || dash >= value.lastIndex) return null
    return parseVersion(value.substring(0, dash))
}

private fun compareBase(a: Triple<Long, Long, Long>, b: Triple<Long, Long, Long>): Int {
    val major = a.first.compareTo(b.first)
    if (major != 0) return major
    val minor = a.second.compareTo(b.second)
    if (minor != 0) return minor
    return a.third.compareTo(b.third)
}

internal fun isUpdateAvailable(
    channel: UpdateChannel,
    candidate: String,
    installed: String,
    installedVersionCode: Long = 0L,
): Boolean = when (channel) {
    UpdateChannel.RELEASE -> {
        val candBase = parseVersion(candidate) ?: return false
        val installedMain = parseMainVersion(installed)
        val installedBase = parseVersion(installed)
        val prereleaseBase = parsePrereleaseBase(installed)
        when {
            installedMain != null -> compareBase(candBase, installedMain.base) > 0
            installedBase != null -> compareBase(candBase, installedBase) > 0
            prereleaseBase != null -> compareBase(candBase, prereleaseBase) >= 0
            else -> false
        }
    }
    UpdateChannel.MAIN -> {
        val cand = parseMainVersion(candidate) ?: return false
        val installedMain = parseMainVersion(installed)
        if (installedMain != null) {
            val cmp = compareBase(cand.base, installedMain.base)
            cmp > 0 || (cmp == 0 && cand.revision > installedMain.revision)
        } else {
            val installedBase = parseVersion(installed) ?: parsePrereleaseBase(installed) ?: return false
            val cmp = compareBase(cand.base, installedBase)
            cmp > 0 || (cmp == 0 && cand.revision > installedVersionCode)
        }
    }
}

internal fun parseStableRelease(
    raw: String,
    installed: String,
    installedVersionCode: Long = 0L,
): Release? {
    val release = JSONObject(raw)
    if (release.opt("draft") != false || release.opt("prerelease") != false) return null
    val tag = release.opt("tag_name") as? String ?: return null
    if (!tag.startsWith("v")) return null
    val version = tag.removePrefix("v")
    if (parseVersion(version) == null) return null
    if (!isUpdateAvailable(UpdateChannel.RELEASE, version, installed, installedVersionCode)) return null
    val downloadUrl = findApkAssetUrl(release, tag) ?: return null
    return Release(version, downloadUrl)
}

internal fun parseMainRelease(
    raw: String,
    manifest: MainManifest,
    installed: String,
    installedVersionCode: Long = 0L,
): Release? {
    val release = JSONObject(raw)
    if (release.opt("draft") != false) return null
    val tag = release.opt("tag_name") as? String ?: return null
    if (tag != manifest.tag) return null
    if (!isUpdateAvailable(UpdateChannel.MAIN, manifest.version, installed, installedVersionCode)) return null
    val downloadUrl = findApkAssetUrl(release, manifest.tag) ?: return null
    return Release(manifest.version, downloadUrl)
}

private fun findApkAssetUrl(release: JSONObject, tag: String): String? {
    val assets = release.optJSONArray("assets") ?: return null
    val expectedUrl = "$REPOSITORY/releases/download/$tag/$APK_ASSET"
    for (i in 0 until assets.length()) {
        val asset = assets.optJSONObject(i) ?: continue
        if (
            asset.opt("name") == APK_ASSET &&
            asset.opt("state") == "uploaded" &&
            asset.opt("browser_download_url") == expectedUrl
        ) {
            return expectedUrl
        }
    }
    return null
}

suspend fun latestRelease(
    channel: UpdateChannel,
    installed: String,
    installedVersionCode: Long = 0L,
): Release? = runInterruptible(Dispatchers.IO) {
    when (channel) {
        UpdateChannel.RELEASE -> {
            val body = fetchText(
                "$API_BASE/releases/latest",
                installed,
                accept = "application/vnd.github+json",
                maxBytes = RELEASE_JSON_MAX_BYTES,
            ) ?: return@runInterruptible null
            parseStableRelease(body, installed, installedVersionCode)
        }
        UpdateChannel.MAIN -> {
            val manifestBody = fetchText(
                MAIN_CHANNEL_MANIFEST_URL,
                installed,
                accept = null,
                maxBytes = MANIFEST_MAX_BYTES,
            ) ?: return@runInterruptible null
            val manifest = parseMainManifest(manifestBody)
                ?: throw IOException("Invalid main channel manifest")
            if (!isUpdateAvailable(UpdateChannel.MAIN, manifest.version, installed, installedVersionCode)) {
                return@runInterruptible null
            }
            val releaseBody = fetchText(
                "$API_BASE/releases/tags/${manifest.tag}",
                installed,
                accept = "application/vnd.github+json",
                maxBytes = RELEASE_JSON_MAX_BYTES,
            ) ?: return@runInterruptible null
            parseMainRelease(releaseBody, manifest, installed, installedVersionCode)
        }
    }
}

private fun fetchText(url: String, installed: String, accept: String?, maxBytes: Int): String? {
    var current = URI.create(url).toURL()
    repeat(MAX_REDIRECTS + 1) { hop ->
        if (!current.protocol.equals("https", ignoreCase = true)) {
            throw IOException("Insecure release URL")
        }
        val conn = current.openConnection() as HttpURLConnection
        try {
            conn.instanceFollowRedirects = false
            conn.connectTimeout = TIMEOUT_MS
            conn.readTimeout = TIMEOUT_MS
            conn.requestMethod = "GET"
            conn.setRequestProperty("User-Agent", "Warren/$installed")
            if (accept != null) conn.setRequestProperty("Accept", accept)
            when (conn.responseCode) {
                HttpURLConnection.HTTP_OK -> {
                    val contentLength = conn.contentLengthLong
                    if (contentLength > maxBytes) throw IOException("Release response too large")
                    return conn.inputStream.use { it.readBoundedUtf8(maxBytes) }
                }
                HttpURLConnection.HTTP_NOT_FOUND -> return null
                HttpURLConnection.HTTP_MOVED_PERM,
                HttpURLConnection.HTTP_MOVED_TEMP,
                HttpURLConnection.HTTP_SEE_OTHER,
                307,
                308 -> {
                    if (hop == MAX_REDIRECTS) throw IOException("Too many redirects")
                    val location = conn.getHeaderField("Location") ?: throw IOException("Missing redirect location")
                    val next = current.toURI().resolve(location).toURL()
                    if (!next.protocol.equals("https", ignoreCase = true)) {
                        throw IOException("Insecure redirect URL")
                    }
                    current = next
                }
                else -> throw IOException("Release request failed")
            }
        } finally {
            conn.disconnect()
        }
    }
    throw IOException("Too many redirects")
}

private fun InputStream.readBoundedUtf8(maxBytes: Int): String {
    val out = ByteArrayOutputStream()
    val buffer = ByteArray(4096)
    var total = 0
    while (true) {
        val count = read(buffer)
        if (count == -1) break
        total += count
        if (total > maxBytes) throw IOException("Release response too large")
        out.write(buffer, 0, count)
    }
    return String(out.toByteArray(), Charsets.UTF_8)
}
