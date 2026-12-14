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

        val invalid = listOf(
            "",
            "v0.4.0",
            "0.4",
            "0.4.0.1",
            "01.4.0",
            "0.04.0",
            "0.4.00",
            "0.4.0-rc.1",
            "0.4.0+1",
            "+0.4.0",
            "a.b.c",
            "999999999999999999999999.0.0",
        )
        for (value in invalid) {
            assertNull(value, parseVersion(value))
        }
    }

    @Test
    fun parseMainVersionAcceptsValidMainBuilds() {
        assertEquals(
            MainVersion(Triple(0L, 4L, 0L), 105L, "0012345"),
            parseMainVersion("0.4.0-main.105.g0012345"),
        )
        assertEquals(
            MainVersion(Triple(1L, 2L, 3L), 1L, "0123456789abcdef0123456789abcdef01234567"),
            parseMainVersion("1.2.3-main.1.g0123456789abcdef0123456789abcdef01234567"),
        )

        val invalid = listOf(
            "0.4.0",
            "v0.4.0-main.1.g0012345",
            "0.4.0-main.0.g0012345",
            "0.4.0-main.01.g0012345",
            "0.4.0-main.1.g001234", // 6 hex chars
            "0.4.0-main.1.g00123456789012345678901234567890123456789", // 41 hex chars
            "0.4.0-main.1.g001234A", // uppercase
            "0.4.0-main.1.g001234g", // non-hex
            "0.4.0-main.1.0012345", // missing g
            "0.4.0-rc.1.g0012345",
        )
        for (value in invalid) {
            assertNull(value, parseMainVersion(value))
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
        val validNoCommit = "# comment\r\n\r\nversion=0.4.0-main.65.g0012345\r\ntag=main-65-g0012345\r\n"
        assertEquals(
            MainManifest("0.4.0-main.65.g0012345", "main-65-g0012345", null),
            parseMainManifest(validNoCommit),
        )

        val validWithCommit = """
            # main channel pointer
            extra=ignored
            version = 0.4.0-main.65.g0012345
            tag = main-65-g0012345
            commit = 0012345abcdef0123456789abcdef01234567890
        """.trimIndent()
        assertEquals(
            MainManifest(
                "0.4.0-main.65.g0012345",
                "main-65-g0012345",
                "0012345abcdef0123456789abcdef01234567890",
            ),
            parseMainManifest(validWithCommit),
        )

        val invalidManifests = listOf(
            "version=0.4.0-main.65.g0012345\n", // missing tag
            "tag=main-65-g0012345\n", // missing version
            "version=0.4.0\ntag=v0.4.0\n", // non-main version
            "version=0.4.0-main.65.g0012345\ntag=main-66-g0012345\n", // mismatched rev
            "version=0.4.0-main.65.g0012345\ntag=../main-65-g0012345\n", // bad tag
            "version=0.4.0-main.65.g0012345\ntag=main-65-g0012345\ncommit=1112345abcdef\n", // mismatched sha
            "version=0.4.0-main.65.g0012345\ntag=main-65-g0012345\ncommit=001234\n", // short commit
            "version=0.4.0-main.65.g0012345\ntag=main-65-g0012345\ncommit=0012345ABCDEF\n", // uppercase commit
            "version=0.4.0-main.65.g0012345\ntag=main-65-g0012345\nversion=0.4.0-main.65.g0012345\n", // dup version
            "version=0.4.0-main.65.g0012345\ntag=main-65-g0012345\ntag=main-65-g0012345\n", // dup tag
            "version=0.4.0-main.65.g0012345\ntag=main-65-g0012345\ncommit=0012345\ncommit=0012345\n", // dup commit
            "no_equals_here\nversion=0.4.0-main.65.g0012345\ntag=main-65-g0012345\n",
            "bad key=1\nversion=0.4.0-main.65.g0012345\ntag=main-65-g0012345\n",
        )
        for (manifest in invalidManifests) {
            assertNull(manifest, parseMainManifest(manifest))
        }
    }

    @Test
    fun isUpdateAvailableReleaseAndMainChannels() {
        // Release channel
        assertFalse(isUpdateAvailable(UpdateChannel.RELEASE, "0.4.0", "0.4.0-main.105.g0012345"))
        assertTrue(isUpdateAvailable(UpdateChannel.RELEASE, "0.4.1", "0.4.0-main.105.g0012345"))
        assertTrue(isUpdateAvailable(UpdateChannel.RELEASE, "0.5.0", "0.4.0-main.105.g0012345"))
        assertFalse(isUpdateAvailable(UpdateChannel.RELEASE, "0.4.0", "0.4.0"))
        assertTrue(isUpdateAvailable(UpdateChannel.RELEASE, "0.4.1", "0.4.0"))
        assertTrue(isUpdateAvailable(UpdateChannel.RELEASE, "0.4.0", "0.4.0-rc.1"))
        assertFalse(isUpdateAvailable(UpdateChannel.RELEASE, "0.4.0", "0.4.1-rc.1"))
        assertFalse(isUpdateAvailable(UpdateChannel.RELEASE, "0.4.0-main.106.g0012345", "0.4.0"))
        assertFalse(isUpdateAvailable(UpdateChannel.RELEASE, "0.4.1", "invalid"))

        // Main channel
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
        val json = releaseJson(
            tag = "v0.4.1",
            draft = false,
            prerelease = false,
            assetName = APK_ASSET,
            assetState = "uploaded",
            downloadUrl = validUrl,
        )
        val parsed = parseStableRelease(json, "0.4.0")
        assertNotNull(parsed)
        assertEquals("0.4.1", parsed?.version)
        assertEquals(validUrl, parsed?.downloadUrl)

        assertNull(parseStableRelease(json, "0.4.1"))
        assertNull(parseStableRelease(json, "0.4.1-main.5.g0012345"))
        assertNotNull(parseStableRelease(json, "0.4.0-main.105.g0012345"))

        assertNull(parseStableRelease(releaseJson(tag = "v0.4.1", draft = true, prerelease = false, assetName = APK_ASSET, assetState = "uploaded", downloadUrl = validUrl), "0.4.0"))
        assertNull(parseStableRelease(releaseJson(tag = "v0.4.1", draft = false, prerelease = true, assetName = APK_ASSET, assetState = "uploaded", downloadUrl = validUrl), "0.4.0"))
        assertNull(parseStableRelease("""{"tag_name":"v0.4.1","assets":[]}""", "0.4.0"))
        assertNull(parseStableRelease(releaseJson(tag = "0.4.1", draft = false, prerelease = false, assetName = APK_ASSET, assetState = "uploaded", downloadUrl = "$REPOSITORY/releases/download/0.4.1/$APK_ASSET"), "0.4.0"))
        assertNull(parseStableRelease(releaseJson(tag = "v0.4.1-rc1", draft = false, prerelease = false, assetName = APK_ASSET, assetState = "uploaded", downloadUrl = "$REPOSITORY/releases/download/v0.4.1-rc1/$APK_ASSET"), "0.4.0"))
        assertNull(parseStableRelease(releaseJson(tag = "v0.4.1", draft = false, prerelease = false, assetName = "other.apk", assetState = "uploaded", downloadUrl = validUrl), "0.4.0"))
        assertNull(parseStableRelease(releaseJson(tag = "v0.4.1", draft = false, prerelease = false, assetName = APK_ASSET, assetState = "starter", downloadUrl = validUrl), "0.4.0"))
        assertNull(parseStableRelease(releaseJson(tag = "v0.4.1", draft = false, prerelease = false, assetName = APK_ASSET, assetState = "uploaded", downloadUrl = "https://evil.example/warren.apk"), "0.4.0"))
    }

    @Test
    fun parseMainReleaseValidatesTagDraftAndAsset() {
        val manifest = MainManifest("0.4.0-main.105.g0012345", "main-105-g0012345", null)
        val validUrl = "$REPOSITORY/releases/download/${manifest.tag}/$APK_ASSET"
        val json = releaseJson(
            tag = manifest.tag,
            draft = false,
            prerelease = true,
            assetName = APK_ASSET,
            assetState = "uploaded",
            downloadUrl = validUrl,
        )

        val parsed = parseMainRelease(json, manifest, "0.4.0", installedVersionCode = 100L)
        assertNotNull(parsed)
        assertEquals(manifest.version, parsed?.version)
        assertEquals(validUrl, parsed?.downloadUrl)

        assertNull(parseMainRelease(json, manifest, "0.4.0", installedVersionCode = 105L))
        assertNull(parseMainRelease(json, manifest, "0.4.0-main.105.gabcdefa"))
        assertNull(parseMainRelease(releaseJson(tag = manifest.tag, draft = true, prerelease = true, assetName = APK_ASSET, assetState = "uploaded", downloadUrl = validUrl), manifest, "0.4.0", 1L))
        assertNull(parseMainRelease(releaseJson(tag = "main-106-g0012345", draft = false, prerelease = true, assetName = APK_ASSET, assetState = "uploaded", downloadUrl = validUrl), manifest, "0.4.0", 1L))
        assertNull(parseMainRelease(releaseJson(tag = manifest.tag, draft = false, prerelease = true, assetName = APK_ASSET, assetState = "starter", downloadUrl = validUrl), manifest, "0.4.0", 1L))
        assertNull(parseMainRelease(releaseJson(tag = manifest.tag, draft = false, prerelease = true, assetName = APK_ASSET, assetState = "uploaded", downloadUrl = "https://evil.example/$APK_ASSET"), manifest, "0.4.0", 1L))
    }

    private fun releaseJson(
        tag: String,
        draft: Boolean,
        prerelease: Boolean,
        assetName: String,
        assetState: String,
        downloadUrl: String,
    ): String = """
        {
          "tag_name": "$tag",
          "draft": $draft,
          "prerelease": $prerelease,
          "assets": [
            {
              "name": "$assetName",
              "state": "$assetState",
              "browser_download_url": "$downloadUrl"
            }
          ]
        }
    """.trimIndent()
}
