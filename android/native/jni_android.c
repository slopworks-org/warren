#include <jni.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

extern char *warrenKeyPair(void);
extern int warrenOpen(int fd, uint32_t local, uint32_t control, uint16_t port);
extern int warrenSwapTun(int fd);
extern void warrenSetForwarding(int enabled);
extern void warrenSetInteractive(int interactive);
extern int warrenSocket(int mesh, int ipv6);
extern int warrenLanPort(void);
extern int warrenSetHub(char *config);
extern int warrenSetLAN(char *config, char *ips, char *relay, int64_t deadline);
extern int warrenSetExit(char *gw, int selected);
extern int warrenSetDNS(char *config);
extern int warrenDNSSocket(int ipv6);
extern char *warrenDirectPaths(void);
extern void warrenSetDebugLogging(int enabled);
extern char *warrenDrainLogs(void);
extern char *warrenMetricsSnapshot(void);
extern void warrenClose(void);

#define BRIDGE(name) Java_org_slopworks_warren_vpn_WireGuard_##name

static jstring to_java(JNIEnv *env, char *s) {
    if (!s) return NULL;
    jstring result = (*env)->NewStringUTF(env, s);
    free(s);
    return result;
}

static jbyteArray to_java_bytes(JNIEnv *env, char *s) {
    if (!s) return NULL;
    size_t len = strlen(s);
    if (len > (size_t)INT32_MAX) {
        free(s);
        return NULL;
    }
    jbyteArray result = (*env)->NewByteArray(env, (jsize)len);
    if (result && len > 0) {
        (*env)->SetByteArrayRegion(env, result, 0, (jsize)len, (const jbyte *)s);
    }
    free(s);
    return result;
}

static jboolean with_cstr(JNIEnv *env, jstring s, int (*fn)(char *)) {
    const char *text = (*env)->GetStringUTFChars(env, s, NULL);
    if (!text) return JNI_FALSE;
    int ok = fn((char *)text);
    (*env)->ReleaseStringUTFChars(env, s, text);
    return ok;
}

JNIEXPORT jstring JNICALL BRIDGE(keyPair)(JNIEnv *env, jobject self) { return to_java(env, warrenKeyPair()); }
JNIEXPORT jboolean JNICALL BRIDGE(open)(JNIEnv *env, jobject self, jint fd, jint local, jint control, jint port) {
    return warrenOpen(fd, (uint32_t)local, (uint32_t)control, (uint16_t)port);
}
JNIEXPORT jboolean JNICALL BRIDGE(swapTun)(JNIEnv *env, jobject self, jint fd) { return warrenSwapTun(fd); }
JNIEXPORT void JNICALL BRIDGE(setForwarding)(JNIEnv *env, jobject self, jboolean enabled) { warrenSetForwarding(enabled); }
JNIEXPORT void JNICALL BRIDGE(setInteractive)(JNIEnv *env, jobject self, jboolean interactive) { warrenSetInteractive(interactive); }
JNIEXPORT jint JNICALL BRIDGE(socket)(JNIEnv *env, jobject self, jboolean mesh, jboolean ipv6) { return warrenSocket(mesh, ipv6); }
JNIEXPORT jint JNICALL BRIDGE(lanPort)(JNIEnv *env, jobject self) { return warrenLanPort(); }
JNIEXPORT jboolean JNICALL BRIDGE(setHub)(JNIEnv *env, jobject self, jstring config) { return with_cstr(env, config, warrenSetHub); }
JNIEXPORT jboolean JNICALL BRIDGE(setExit)(JNIEnv *env, jobject self, jstring gw, jboolean selected) {
    const char *text = (*env)->GetStringUTFChars(env, gw, NULL);
    if (!text) return JNI_FALSE;
    int ok = warrenSetExit((char *)text, selected ? 1 : 0);
    (*env)->ReleaseStringUTFChars(env, gw, text);
    return ok;
}
JNIEXPORT jboolean JNICALL BRIDGE(setDns)(JNIEnv *env, jobject self, jstring config) { return with_cstr(env, config, warrenSetDNS); }
JNIEXPORT jstring JNICALL BRIDGE(directPaths)(JNIEnv *env, jobject self) { return to_java(env, warrenDirectPaths()); }
JNIEXPORT void JNICALL BRIDGE(setDebugLogging)(JNIEnv *env, jobject self, jboolean enabled) { warrenSetDebugLogging(enabled); }
JNIEXPORT jbyteArray JNICALL BRIDGE(drainLogs)(JNIEnv *env, jobject self) { return to_java_bytes(env, warrenDrainLogs()); }
JNIEXPORT jbyteArray JNICALL BRIDGE(metricsSnapshot)(JNIEnv *env, jobject self) { return to_java_bytes(env, warrenMetricsSnapshot()); }
JNIEXPORT void JNICALL BRIDGE(close)(JNIEnv *env, jobject self) { warrenClose(); }

JNIEXPORT jboolean JNICALL BRIDGE(setLan)(JNIEnv *env, jobject self, jstring config, jstring ips, jlong deadline, jstring relay) {
    const char *text = (*env)->GetStringUTFChars(env, config, NULL);
    const char *addresses = text ? (*env)->GetStringUTFChars(env, ips, NULL) : NULL;
    const char *transport = addresses ? (*env)->GetStringUTFChars(env, relay, NULL) : NULL;
    int ok = transport ? warrenSetLAN((char *)text, (char *)addresses, (char *)transport, (int64_t)deadline) : JNI_FALSE;
    if (transport) (*env)->ReleaseStringUTFChars(env, relay, transport);
    if (addresses) (*env)->ReleaseStringUTFChars(env, ips, addresses);
    if (text) (*env)->ReleaseStringUTFChars(env, config, text);
    return ok;
}

JNIEXPORT jintArray JNICALL BRIDGE(dnsSockets)(JNIEnv *env, jobject self) {
    jint fds[2] = { warrenDNSSocket(0), warrenDNSSocket(1) };
    jintArray out = (*env)->NewIntArray(env, 2);
    if (out) (*env)->SetIntArrayRegion(env, out, 0, 2, fds);
    return out;
}
