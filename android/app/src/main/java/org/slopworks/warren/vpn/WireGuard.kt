package org.slopworks.warren.vpn

internal object WireGuard {
    init { System.loadLibrary("warrenwg") }

    external fun keyPair(): String?
    external fun open(fd: Int, local: Int, control: Int, port: Int): Boolean
    // Transfers ownership of fd to native code on both success and failure, matching open().
    external fun swapTun(fd: Int): Boolean
    external fun setForwarding(enabled: Boolean)
    external fun setInteractive(interactive: Boolean)
    external fun socket(mesh: Boolean, ipv6: Boolean): Int
    external fun lanPort(): Int
    external fun setHub(config: String): Boolean
    external fun setLan(config: String, ips: String, deadlineNanos: Long, relay: String): Boolean
    external fun setExit(gw: String, selected: Boolean): Boolean
    external fun setDns(config: String): Boolean
    external fun dnsSockets(): IntArray
    external fun directPaths(): String
    external fun setDebugLogging(enabled: Boolean)
    external fun drainLogs(): ByteArray?
    external fun metricsSnapshot(): ByteArray?
    external fun close()
}
