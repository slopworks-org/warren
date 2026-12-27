package org.slopworks.warren.agent

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.AtomicFile
import androidx.core.content.edit
import org.json.JSONObject
import java.io.File
import java.io.FileNotFoundException
import java.security.KeyStore
import java.util.Base64
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

internal class Profile(val server: String, val privateKey: String, val config: AgentConfig) {
    fun withConfig(config: AgentConfig) = Profile(server, privateKey, config)
}

internal class PendingEnrollment(
    val server: String,
    val privateKey: String,
    val token: ByteArray,
    val request: SignedRequest,
)

internal class ProfileStore(
    private val readBytes: () -> ByteArray,
    private val writeBytes: (ByteArray) -> Unit,
    private val key: (create: Boolean) -> SecretKey,
    private val legacyWantsVpn: () -> Boolean,
    private val fileExists: () -> Boolean = { true },
    private val readReadyHint: () -> Boolean? = { null },
    private val writeReadyHint: (Boolean) -> Unit = {},
) {
    constructor(context: Context) : this(
        file = File(context.noBackupFilesDir, "agent"),
        prefs = context.getSharedPreferences("connection", Context.MODE_PRIVATE),
    )

    private constructor(file: File, prefs: android.content.SharedPreferences, atomic: AtomicFile = AtomicFile(file)) : this(
        readBytes = atomic::readFully,
        writeBytes = atomic::writeVerified,
        key = ::androidKey,
        legacyWantsVpn = { prefs.getBoolean("connected", false) },
        fileExists = { file.exists() || File(file.parentFile, "${file.name}.bak").exists() },
        readReadyHint = { if (prefs.contains("ready")) prefs.getBoolean("ready", false) else null },
        writeReadyHint = { ready -> prefs.edit { putBoolean("ready", ready) } },
    )

    fun canConnectFast(): Boolean = readReadyHint() ?: fileExists()

    fun enableVpnIfEnrolled(): Boolean = synchronized(lock) {
        val json = read()
        if (!json.ready()) return false
        if (!json.wantsVpn()) write(json.put("connected", true))
        true
    }

    var wantsVpn: Boolean
        get() = synchronized(lock) { read().wantsVpn() }
        set(value) = synchronized(lock) {
            val json = read()
            if (value) check(json.ready())
            if (json.wantsVpn() != value) write(json.put("connected", value))
        }

    fun load(): Profile? = synchronized(lock) { read().profile() }
    fun activeProfile(): Profile? = synchronized(lock) { read().takeIf { it.wantsVpn() }?.profile() }
    fun enrollmentState(): Pair<Profile?, Boolean> = synchronized(lock) { read().let { it.profile() to it.has("pending") } }

    fun beginEnrollment(pending: PendingEnrollment) = synchronized(lock) {
        val json = read()
        check(!json.has("pending"))
        write(json.put("pending", JSONObject()
            .put("server", pending.server)
            .put("key", pending.privateKey)
            .put("token", Base64.getEncoder().encodeToString(pending.token))
            .put("nonce", pending.request.nonce)
            .put("request", pending.request.body)))
    }

    fun pendingEnrollment(): PendingEnrollment = synchronized(lock) {
        val tx = read().getJSONObject("pending")
        PendingEnrollment(
            tx.getString("server"),
            tx.privateKey(),
            Base64.getDecoder().decode(tx.getString("token")),
            SignedRequest(tx.getString("nonce"), tx.getString("request")),
        )
    }

    fun cancelEnrollment() = synchronized(lock) {
        val json = read()
        if (json.remove("pending") != null) write(json)
    }

    fun pauseForEnrollment(pending: PendingEnrollment) = synchronized(lock) {
        val json = read()
        val tx = json.transaction(pending)
        if (json.ready()) {
            tx.put("retiring", true)
            write(json.put("connected", false))
        }
    }

    fun completeEnrollment(pending: PendingEnrollment, profile: Profile) = synchronized(lock) {
        val json = read()
        json.transaction(pending)
        check(!json.has("key") || json.retiring())
        json.remove("pending")
        write(json.put("server", profile.server).put("key", profile.privateKey)
            .put("config", AgentConfig.bootstrapWire(profile.config.wire)).put("connected", false))
    }

    fun saveConfig(profile: Profile) = synchronized(lock) {
        val json = read()
        if (json.wantsVpn() && json.optString("key") == profile.privateKey) {
            val bootstrap = AgentConfig.bootstrapWire(profile.config.wire)
            if (json.getString("config") != bootstrap) write(json.put("config", bootstrap))
        }
    }

    private fun JSONObject.transaction(pending: PendingEnrollment): JSONObject =
        getJSONObject("pending").also { check(it.getString("request") == pending.request.body) }

    private fun JSONObject.retiring() = optJSONObject("pending")?.optBoolean("retiring") == true
    private fun JSONObject.ready() = has("key") && !retiring()
    private fun JSONObject.wantsVpn() = ready() && optBoolean("connected", legacyWantsVpn())
    private fun JSONObject.privateKey() = getString("key").also { require(Regex("[0-9a-f]{64}").matches(it)) }
    private fun JSONObject.profile(): Profile? =
        if (has("key")) Profile(getString("server"), privateKey(), AgentConfig.parse(Pairs.parse(getString("config")))) else null

    private fun syncReadyHint(ready: Boolean) {
        if (readReadyHint() != ready) writeReadyHint(ready)
    }

    private fun read(): JSONObject {
        val bytes = try {
            readBytes()
        } catch (_: FileNotFoundException) {
            syncReadyHint(false)
            return JSONObject()
        }
        require(bytes.size in 29..(1024 * 1024))
        val cipher = Cipher.getInstance("AES/GCM/NoPadding").apply {
            init(Cipher.DECRYPT_MODE, key(false), GCMParameterSpec(128, bytes.copyOfRange(0, 12)))
        }
        val plain = cipher.doFinal(bytes, 12, bytes.size - 12)
        val json = try { JSONObject(String(plain, Charsets.UTF_8)) } finally { plain.fill(0) }
        if (json.has("config")) {
            val wire = json.getString("config")
            val bootstrap = AgentConfig.bootstrapWire(wire)
            if (wire != bootstrap) write(json.put("config", bootstrap))
        }
        syncReadyHint(json.ready())
        return json
    }

    private fun write(json: JSONObject) {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding").apply { init(Cipher.ENCRYPT_MODE, key(true)) }
        check(cipher.iv.size == 12)
        val plain = json.toString().toByteArray(Charsets.UTF_8)
        val bytes = try { cipher.iv + cipher.doFinal(plain) } finally { plain.fill(0) }
        writeBytes(bytes)
        syncReadyHint(json.ready())
    }

    companion object {
        private const val KEY_ALIAS = "warren.agent.v1"
        private val lock = Any()

        private fun androidKey(create: Boolean): SecretKey {
            val store = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
            (store.getKey(KEY_ALIAS, null) as? SecretKey)?.let { return it }
            check(create)
            return KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore").run {
                init(KeyGenParameterSpec.Builder(KEY_ALIAS, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                    .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                    .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                    .setKeySize(256)
                    .build())
                generateKey()
            }
        }
    }
}

private fun AtomicFile.writeVerified(bytes: ByteArray) {
    val out = startWrite()
    try {
        out.write(bytes)
        out.fd.sync()
    } catch (e: Exception) {
        failWrite(out)
        throw e
    }
    finishWrite(out)
    check(readFully().contentEquals(bytes))
}
