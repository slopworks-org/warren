package org.slopworks.warren.updates

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.runInterruptible
import org.json.JSONObject
import org.slopworks.warren.agent.readBoundedUtf8
import java.io.IOException
import java.net.HttpURLConnection
import java.net.URI

enum class UpdateChannel(val wireName: String) {
    RELEASE("release"),
    MAIN("main");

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

private fun parseDecimal(part: String): Long? =
    part.takeIf { it.isNotEmpty() && !(it.length > 1 && it[0] == '0') && it.all { c -> c in '0'..'9' } }?.toLongOrNull()

private fun isValidSha(sha: String) = sha.length in 7..40 && sha.all { it in '0'..'9' || it in 'a'..'f' }

internal fun parseVersion(value: String): Triple<Long, Long, Long>? {
    val p = value.split('.')
    if (p.size != 3) return null
    return Triple(parseDecimal(p[0]) ?: return null, parseDecimal(p[1]) ?: return null, parseDecimal(p[2]) ?: return null)
}

internal fun parseMainVersion(value: String): MainVersion? {
    val i = value.indexOf("-main.").takeIf { it >= 0 } ?: return null
    val base = parseVersion(value.substring(0, i)) ?: return null
    val suffix = value.substring(i + "-main.".length)
    val g = suffix.indexOf(".g").takeIf { it >= 0 } ?: return null
    val rev = parseDecimal(suffix.substring(0, g))?.takeIf { it >= 1L } ?: return null
    val sha = suffix.substring(g + 2).takeIf(::isValidSha) ?: return null
    return MainVersion(base, rev, sha)
}

internal fun isValidReleaseVersion(value: String) = parseVersion(value) != null || parseMainVersion(value) != null

internal fun defaultChannelFor(installed: String) =
    if (parseMainVersion(installed) != null) UpdateChannel.MAIN else UpdateChannel.RELEASE

internal fun parseMainManifest(text: String): MainManifest? {
    val values = HashMap<String, String>()
    for (rawLine in text.lineSequence()) {
        val line = rawLine.trimEnd('\r')
        if (line.isBlank() || line.startsWith('#')) continue
        val eq = line.indexOf('=').takeIf { it >= 0 } ?: return null
        val key = line.substring(0, eq).trim()
        if (key.isEmpty() || !key.all { it in 'A'..'Z' || it in 'a'..'z' || it in '0'..'9' || it == '_' }) return null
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

private fun parsePrereleaseBase(value: String): Triple<Long, Long, Long>? =
    value.indexOf('-').takeIf { it in 1 until value.lastIndex }?.let { parseVersion(value.substring(0, it)) }

private fun compareBase(a: Triple<Long, Long, Long>, b: Triple<Long, Long, Long>): Int =
    compareValuesBy(a, b, { it.first }, { it.second }, { it.third })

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

private fun parseReleaseJson(
    raw: String,
    channel: UpdateChannel,
    installed: String,
    installedVersionCode: Long,
    requireNonPrerelease: Boolean,
    resolveVersion: (tag: String) -> String?,
): Release? {
    val release = JSONObject(raw)
    if (release.opt("draft") != false || (requireNonPrerelease && release.opt("prerelease") != false)) return null
    val tag = release.opt("tag_name") as? String ?: return null
    val version = resolveVersion(tag) ?: return null
    if (!isUpdateAvailable(channel, version, installed, installedVersionCode)) return null
    val assets = release.optJSONArray("assets") ?: return null
    val expectedUrl = "$REPOSITORY/releases/download/$tag/$APK_ASSET"
    for (i in 0 until assets.length()) {
        val asset = assets.optJSONObject(i) ?: continue
        if (asset.opt("name") == APK_ASSET && asset.opt("state") == "uploaded" && asset.opt("browser_download_url") == expectedUrl) {
            return Release(version, expectedUrl)
        }
    }
    return null
}

internal fun parseStableRelease(raw: String, installed: String, installedVersionCode: Long = 0L): Release? =
    parseReleaseJson(raw, UpdateChannel.RELEASE, installed, installedVersionCode, requireNonPrerelease = true) { tag ->
        tag.takeIf { it.startsWith("v") }?.removePrefix("v")?.takeIf { parseVersion(it) != null }
    }

internal fun parseMainRelease(raw: String, manifest: MainManifest, installed: String, installedVersionCode: Long = 0L): Release? =
    parseReleaseJson(raw, UpdateChannel.MAIN, installed, installedVersionCode, requireNonPrerelease = false) { tag ->
        manifest.version.takeIf { tag == manifest.tag }
    }

suspend fun latestRelease(channel: UpdateChannel, installed: String, installedVersionCode: Long = 0L): Release? =
    runInterruptible(Dispatchers.IO) {
        when (channel) {
            UpdateChannel.RELEASE -> fetchText("$API_BASE/releases/latest", installed, "application/vnd.github+json", RELEASE_JSON_MAX_BYTES)
                ?.let { parseStableRelease(it, installed, installedVersionCode) }
            UpdateChannel.MAIN -> {
                val manifestBody = fetchText(MAIN_CHANNEL_MANIFEST_URL, installed, null, MANIFEST_MAX_BYTES) ?: return@runInterruptible null
                val manifest = parseMainManifest(manifestBody) ?: throw IOException("Invalid main channel manifest")
                if (!isUpdateAvailable(UpdateChannel.MAIN, manifest.version, installed, installedVersionCode)) return@runInterruptible null
                fetchText("$API_BASE/releases/tags/${manifest.tag}", installed, "application/vnd.github+json", RELEASE_JSON_MAX_BYTES)
                    ?.let { parseMainRelease(it, manifest, installed, installedVersionCode) }
            }
        }
    }

private fun fetchText(url: String, installed: String, accept: String?, maxBytes: Int): String? {
    var current = URI.create(url).toURL()
    repeat(MAX_REDIRECTS + 1) { hop ->
        if (!current.protocol.equals("https", ignoreCase = true)) throw IOException("Insecure release URL")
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
                    if (conn.contentLengthLong > maxBytes) throw IOException("Release response too large")
                    return conn.inputStream.use { it.readBoundedUtf8(maxBytes) }
                }
                HttpURLConnection.HTTP_NOT_FOUND -> return null
                HttpURLConnection.HTTP_MOVED_PERM, HttpURLConnection.HTTP_MOVED_TEMP, HttpURLConnection.HTTP_SEE_OTHER, 307, 308 -> {
                    if (hop == MAX_REDIRECTS) throw IOException("Too many redirects")
                    val location = conn.getHeaderField("Location") ?: throw IOException("Missing redirect location")
                    val next = current.toURI().resolve(location).toURL()
                    if (!next.protocol.equals("https", ignoreCase = true)) throw IOException("Insecure redirect URL")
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
