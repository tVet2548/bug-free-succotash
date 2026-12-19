#pragma once

#include <cstddef>
#include <cstdint>
#ifdef IOSVM_SEP_OPENSSL
#include <openssl/crypto.h>
#include <openssl/sha.h>
#endif

namespace iosvm {

// 15G77 AppleSEPKeyStore codec table: see docs/sep_0x12.md.
// Selector 3 has a verified wire shape but unverified service semantics.
enum class KeyStoreLayout { Unknown, Invalid, Valid };

// Validate only request framing, without retaining any context or blob bytes.
// A well-formed request says nothing about the existence or state of a keybag.
inline KeyStoreLayout checkKeyStoreLayout(uint8_t selector, const uint8_t* data, size_t size) {
    size_t fieldsBeforeLength;
    switch (selector) {
        case 1: // create (0x6962394)
        case 4: // state (0x69629e4)
            fieldsBeforeLength = 20; // result, u64, two u32
            break;
        case 3: // 0x69627dc
            fieldsBeforeLength = 12; // result, u64
            break;
        default:
            return KeyStoreLayout::Unknown;
    }
    auto le32 = [](const uint8_t* p) {
        return uint32_t{p[0]} | (uint32_t{p[1]} << 8) |
               (uint32_t{p[2]} << 16) | (uint32_t{p[3]} << 24);
    };
    // SKS advances over the entire padded context even when it copies only
    // the first 72 bytes (docs/sep_real_firmware.md, payload +0x120344).
    const size_t fixedBytes = 4 + fieldsBeforeLength + 4;
    if (!data || size < fixedBytes || size % 4 != 0) return KeyStoreLayout::Invalid;
    const uint32_t contextBytes = le32(data);
    if (contextBytes > UINT32_MAX - 3 || contextBytes > size - fixedBytes)
        return KeyStoreLayout::Invalid;
    const size_t resultOffset = size_t{4} + ((contextBytes + 3u) & ~3u);
    // The protected context path transforms the body before field decoding.
    if (contextBytes > 0x1c && (data[4 + 0x1c] & 1)) return KeyStoreLayout::Unknown;
    if (le32(data + resultOffset) != 0) return KeyStoreLayout::Invalid;
    const size_t blobLengthOffset = resultOffset + fieldsBeforeLength;
    const size_t blobOffset = blobLengthOffset + 4;
    const size_t available = size - blobOffset;
    const size_t blobBytes = le32(data + blobLengthOffset);
    return blobBytes <= available && available - blobBytes < 4
        ? KeyStoreLayout::Valid : KeyStoreLayout::Invalid;
}

// Error-only dispatch for the empty virtual handle registry. Zero means
// unsupported, never a successful reply. See docs/sep_real_firmware.md.
inline int keyStoreRequestError(uint8_t selector, const uint8_t* data, size_t size) {
    const auto layout = checkKeyStoreLayout(selector, data, size);
    if (layout == KeyStoreLayout::Invalid) return -13;
#ifdef IOSVM_SEP_OPENSSL
    if (layout != KeyStoreLayout::Valid || size < 92 || data[0] != 72 || data[1] || data[2] || data[3])
        return 0;
    const auto* context = data + 4;
    if (context[16] != 1 || context[17] || context[18] || context[19]) return -13;
    // Clear v1: the last 56 context bytes and body are contiguous. The
    // truncated digest checks integrity, not the identity of a caller.
    unsigned char digest[SHA256_DIGEST_LENGTH];
    if (!SHA256(context + 16, size - 20, digest)) return 0;
    if (CRYPTO_memcmp(digest, context, 16) != 0) return -13;
    bool hasCaller = false;
    for (size_t i = 80; i < 88; ++i) hasCaller |= data[i] != 0;
    if (!hasCaller) return -11;
    // A nonzero session ID requires a separate session lookup.
    for (size_t i = 32; i < 40; ++i)
        if (context[i]) return 0;
    if (selector == 4) return -3;
#endif
    return 0;
}

} // namespace iosvm
