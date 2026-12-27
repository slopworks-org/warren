package org.slopworks.warren.updates

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class ReleasesTest {
    @Test
    fun parseVersionAcceptsStrictSemver() {
        assertEquals(Triple(0L, 4L, 0L), parseVersion("0.4.0"))
        assertEquals(Triple(12L, 0L, 345L), parseVersion("12.0.345"))
        for (bad in listOf("", "v0.4.0", "0.4", "0.4.0.1", "01.4.0", "0.04.0", "0.4.00", "0.4.0-rc.1", "0.4.0+1", "+0.4.0", "a.b.c", "999999999999999999999999.0.0")) {
            assertNull(bad, parseVersion(bad))
        }
    }

    @Test
    fun parseMainVersionAcceptsValidMainBuilds() {
        assertEquals(MainVersion(Triple(0L, 4L, 0L), 105L, "0012345"), parseMainVersion("0.4.0-main.105.g0012345"))
        assertEquals(
            MainVersion(Triple(1L, 2L, 3L), 1L, "0123456789abcdef0123456789abcdef01234567"),
            parseMainVersion("1.2.3-main.1.g0123456789abcdef0123456789abcdef01234567"),
        )
        for (bad in listOf(
            "0.4.0", "v0.4.0-main.1.g0012345", "0.4.0-main.0.g0012345", "0.4.0-main.01.g0012345",
            "0.4.0-main.1.g001234", "0.4.0-main.1.g00123456789012345678901234567890123456789",
            "0.4.0-main.1.g001234A", "0.4.0-main.1.g001234g", "0.4.0-main.1.0012345", "0.4.0-rc.1.g0012345",
        )) {
            assertNull(bad, parseMainVersion(bad))
        }
    }

    @Test
    fun validReleaseVersionAndDefaultChannel() {
        assertTrue(isValidReleaseVersion("0.4.0"))
        assertTrue(isValidReleaseVersion("0.4.0-main.105.g0012345"))
        assertFalse(isValidReleaseVersion("v0.4.0"))
        assertFalse(isValidReleaseVersion("0.4.0-rc.1"))
        assertEquals(UpdateChannel.RELEASE, defaultChannelFor("0.4.0"))
        assertEquals(UpdateChannel.RELEASE, defaultChannelFor("0.4.0-rc.1"))
        assertEquals(UpdateChannel.MAIN, defaultChannelFor("0.4.0-main.105.g0012345"))
        assertEquals(UpdateChannel.RELEASE, UpdateChannel.parse("release"))
        assertEquals(UpdateChannel.MAIN, UpdateChannel.parse("main"))
        assertNull(UpdateChannel.parse("beta"))
        assertNull(UpdateChannel.parse(null))
    }

    @Test
    fun parseMainManifestValidatesFieldsAndIntegrity() {
        assertEquals(
            MainManifest("0.4.0-main.65.g0012345", "main-65-g0012345", null),
            parseMainManifest("# comment\r\n\r\nversion=0.4.0-main.65.g0012345\r\ntag=main-65-g0012345\r\n"),
        )
        assertEquals(
            MainManifest("0.4.0-main.65.g0012345", "main-65-g0012345", "0012345abcdef0123456789abcdef01234567890"),
            parseMainManifest("# main channel pointer\nextra=ignored\nversion = 0.4.0-main.65.g0012345\ntag = main-65-g0012345\ncommit = 0012345abcdef0123456789abcdef01234567890"),
        )
        val ok = "version=0.4.0-main.65.g0012345\ntag=main-65-g0012345\n"
        for (bad in listOf(
            "version=0.4.0-main.65.g0012345\n", "tag=main-65-g0012345\n", "version=0.4.0\ntag=v0.4.0\n",
            "version=0.4.0-main.65.g0012345\ntag=main-66-g0012345\n", "version=0.4.0-main.65.g0012345\ntag=../main-65-g0012345\n",
            "${ok}commit=1112345abcdef\n", "${ok}commit=001234\n", "${ok}commit=0012345ABCDEF\n",
            "${ok}version=0.4.0-main.65.g0012345\n", "${ok}tag=main-65-g0012345\n",
            "${ok}commit=0012345\ncommit=0012345\n", "no_equals_here\n$ok", "bad key=1\n$ok",
        )) {
            assertNull(bad, parseMainManifest(bad))
        }
    }

    @Test
    fun isUpdateAvailableReleaseAndMainChannels() {
        assertFalse(isUpdateAvailable(UpdateChannel.RELEASE, "0.4.0", "0.4.0-main.105.g0012345"))
        assertTrue(isUpdateAvailable(UpdateChannel.RELEASE, "0.4.1", "0.4.0-main.105.g0012345"))
        assertTrue(isUpdateAvailable(UpdateChannel.RELEASE, "0.5.0", "0.4.0-main.105.g0012345"))
        assertFalse(isUpdateAvailable(UpdateChannel.RELEASE, "0.4.0", "0.4.0"))
        assertTrue(isUpdateAvailable(UpdateChannel.RELEASE, "0.4.1", "0.4.0"))
        assertTrue(isUpdateAvailable(UpdateChannel.RELEASE, "0.4.0", "0.4.0-rc.1"))
        assertFalse(isUpdateAvailable(UpdateChannel.RELEASE, "0.4.0", "0.4.1-rc.1"))
        assertFalse(isUpdateAvailable(UpdateChannel.RELEASE, "0.4.0-main.106.g0012345", "0.4.0"))
        assertFalse(isUpdateAvailable(UpdateChannel.RELEASE, "0.4.1", "invalid"))

        assertTrue(isUpdateAvailable(UpdateChannel.MAIN, "0.4.0-main.105.g0012345", "0.4.0", 100L))
        assertFalse(isUpdateAvailable(UpdateChannel.MAIN, "0.4.0-main.100.g0012345", "0.4.0", 100L))
        assertTrue(isUpdateAvailable(UpdateChannel.MAIN, "0.4.0-main.105.g0012345", "0.4.0", 1L))
        assertTrue(isUpdateAvailable(UpdateChannel.MAIN, "0.4.0-main.105.g0012345", "0.4.0-main.104.gabcdefa"))
        assertFalse(isUpdateAvailable(UpdateChannel.MAIN, "0.4.0-main.105.g0012345", "0.4.0-main.105.gabcdefa"))
        assertFalse(isUpdateAvailable(UpdateChannel.MAIN, "0.4.0-main.104.g0012345", "0.4.0-main.105.gabcdefa"))
        assertTrue(isUpdateAvailable(UpdateChannel.MAIN, "0.5.0-main.1.g0012345", "0.4.0-main.105.gabcdefa"))
        assertFalse(isUpdateAvailable(UpdateChannel.MAIN, "0.3.9-main.999.g0012345", "0.4.0", 1L))
        assertTrue(isUpdateAvailable(UpdateChannel.MAIN, "0.4.0-main.105.g0012345", "0.4.0-rc.1", 1L))
        assertFalse(isUpdateAvailable(UpdateChannel.MAIN, "0.4.1", "0.4.0", 1L))
    }

    @Test
    fun parseStableReleaseValidatesMetadataAndAsset() {
        val validUrl = "$REPOSITORY/releases/download/v0.4.1/$APK_ASSET"
        val json = releaseJson()
        val parsed = parseStableRelease(json, "0.4.0")
        assertEquals(Release("0.4.1", validUrl), parsed)
        assertNull(parseStableRelease(json, "0.4.1"))
        assertNull(parseStableRelease(json, "0.4.1-main.5.g0012345"))
        assertNotNull(parseStableRelease(json, "0.4.0-main.105.g0012345"))

        for (bad in listOf(
            releaseJson(draft = true),
            releaseJson(prerelease = true),
            """{"tag_name":"v0.4.1","assets":[]}""",
            releaseJson(tag = "0.4.1"),
            releaseJson(tag = "v0.4.1-rc1"),
            releaseJson(assetName = "other.apk"),
            releaseJson(assetState = "starter"),
            releaseJson(downloadUrl = "https://evil.example/warren.apk"),
        )) {
            assertNull(parseStableRelease(bad, "0.4.0"))
        }
    }

    @Test
    fun parseMainReleaseValidatesTagDraftAndAsset() {
        val manifest = MainManifest("0.4.0-main.105.g0012345", "main-105-g0012345", null)
        val validUrl = "$REPOSITORY/releases/download/${manifest.tag}/$APK_ASSET"
        val json = releaseJson(tag = manifest.tag, prerelease = true)
        assertEquals(Release(manifest.version, validUrl), parseMainRelease(json, manifest, "0.4.0", 100L))
        assertNull(parseMainRelease(json, manifest, "0.4.0", 105L))
        assertNull(parseMainRelease(json, manifest, "0.4.0-main.105.gabcdefa"))

        for (bad in listOf(
            releaseJson(tag = manifest.tag, draft = true, prerelease = true),
            releaseJson(tag = "main-106-g0012345", prerelease = true, downloadUrl = validUrl),
            releaseJson(tag = manifest.tag, prerelease = true, assetState = "starter"),
            releaseJson(tag = manifest.tag, prerelease = true, downloadUrl = "https://evil.example/$APK_ASSET"),
        )) {
            assertNull(parseMainRelease(bad, manifest, "0.4.0", 1L))
        }
    }

    private fun releaseJson(
        tag: String = "v0.4.1",
        draft: Boolean = false,
        prerelease: Boolean = false,
        assetName: String = APK_ASSET,
        assetState: String = "uploaded",
        downloadUrl: String = "$REPOSITORY/releases/download/$tag/$APK_ASSET",
    ) = """{"tag_name":"$tag","draft":$draft,"prerelease":$prerelease,"assets":[{"name":"$assetName","state":"$assetState","browser_download_url":"$downloadUrl"}]}"""
}
