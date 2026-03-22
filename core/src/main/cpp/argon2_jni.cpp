#include <jni.h>
#include <cstring>
#include <vector>

#include "argon2.h"

namespace {

    constexpr jint kArgon2Version19 = 0x13;
    constexpr jint kMinSaltLen = 16;
    constexpr jint kMaxSaltLen = 32;
    constexpr jint kMaxOutLen = 64;

    constexpr jint kMinMemoryKiB = 8 * 1024;
    constexpr jint kMaxMemoryKiB = 128 * 1024;
    constexpr jint kMinTimeCost = 1;
    constexpr jint kMaxTimeCost = 4;
    constexpr jint kSupportedParallelism = 1;

    void throw_illegal_argument(JNIEnv* env, const char* message) {
        jclass ex = env->FindClass("java/lang/IllegalArgumentException");
        if (ex != nullptr) {
            env->ThrowNew(ex, message);
        }
    }

    void throw_illegal_state(JNIEnv* env, const char* message) {
        jclass ex = env->FindClass("java/lang/IllegalStateException");
        if (ex != nullptr) {
            env->ThrowNew(ex, message);
        }
    }

    void secure_wipe(void* ptr, size_t len) {
        if (ptr == nullptr || len == 0) {
            return;
        }

#if defined(__STDC_LIB_EXT1__)
        memset_s(ptr, len, 0, len);
#else
        volatile unsigned char* p = static_cast<volatile unsigned char*>(ptr);
        while (len-- > 0) {
            *p++ = 0;
        }
#endif
    }

    bool copy_jbyte_array(JNIEnv* env, jbyteArray src, std::vector<unsigned char>& dst) {
        if (src == nullptr) {
            return false;
        }

        const jsize len = env->GetArrayLength(src);
        if (len < 0) {
            return false;
        }

        dst.resize(static_cast<size_t>(len));
        if (len == 0) {
            return true;
        }

        env->GetByteArrayRegion(
                src,
                0,
                len,
                reinterpret_cast<jbyte*>(dst.data())
        );

        return !env->ExceptionCheck();
    }

} // namespace

extern "C"
JNIEXPORT jbyteArray JNICALL
Java_com_codeveil_veilvault_vault_Argon2Native_deriveKeyArgon2id(
        JNIEnv* env,
        jobject /* this */,
        jbyteArray passwordBytes,
        jbyteArray saltBytes,
        jint mKiB,
        jint t,
        jint p,
        jint outLen,
        jint version
) {
    if (passwordBytes == nullptr || saltBytes == nullptr) {
        throw_illegal_argument(env, "passwordBytes and salt must be non-null");
        return nullptr;
    }

    if (version != kArgon2Version19) {
        throw_illegal_argument(env, "Unsupported Argon2 version");
        return nullptr;
    }

    if (mKiB < kMinMemoryKiB || mKiB > kMaxMemoryKiB) {
        throw_illegal_argument(env, "Argon2 memory cost exceeds supported limits");
        return nullptr;
    }

    if (t < kMinTimeCost || t > kMaxTimeCost) {
        throw_illegal_argument(env, "Argon2 time cost exceeds supported limits");
        return nullptr;
    }

    if (p != kSupportedParallelism) {
        throw_illegal_argument(env, "Unsupported Argon2 parallelism");
        return nullptr;
    }

    if (outLen <= 0 || outLen > kMaxOutLen) {
        throw_illegal_argument(env, "Invalid Argon2 output length");
        return nullptr;
    }

    const jsize pwdLen = env->GetArrayLength(passwordBytes);
    const jsize saltLen = env->GetArrayLength(saltBytes);

    if (pwdLen <= 0 || saltLen < kMinSaltLen || saltLen > kMaxSaltLen) {
        throw_illegal_argument(env, "Invalid password/salt length");
        return nullptr;
    }

    std::vector<unsigned char> passwordCopy;
    std::vector<unsigned char> saltCopy;
    unsigned char out[kMaxOutLen];
    secure_wipe(out, sizeof(out));

    if (!copy_jbyte_array(env, passwordBytes, passwordCopy)) {
        secure_wipe(out, sizeof(out));
        return nullptr;
    }

    if (!copy_jbyte_array(env, saltBytes, saltCopy)) {
        secure_wipe(passwordCopy.data(), passwordCopy.size());
        secure_wipe(out, sizeof(out));
        return nullptr;
    }

    const int rc = argon2id_hash_raw(
            static_cast<uint32_t>(t),
            static_cast<uint32_t>(mKiB),
            static_cast<uint32_t>(p),
            passwordCopy.data(),
            passwordCopy.size(),
            saltCopy.data(),
            saltCopy.size(),
            out,
            static_cast<size_t>(outLen)
    );

    secure_wipe(passwordCopy.data(), passwordCopy.size());
    secure_wipe(saltCopy.data(), saltCopy.size());

    if (rc != ARGON2_OK) {
        secure_wipe(out, sizeof(out));
        throw_illegal_state(env, "Argon2id derivation failed");
        return nullptr;
    }

    jbyteArray result = env->NewByteArray(outLen);
    if (result == nullptr) {
        secure_wipe(out, sizeof(out));
        throw_illegal_state(env, "Failed to allocate result buffer");
        return nullptr;
    }

    env->SetByteArrayRegion(
            result,
            0,
            outLen,
            reinterpret_cast<const jbyte*>(out)
    );

    secure_wipe(out, sizeof(out));

    if (env->ExceptionCheck()) {
        throw_illegal_state(env, "Failed to write Argon2 result");
        return nullptr;
    }

    return result;
}
