#pragma once

#include <cstddef>
#include <cstdint>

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
    if (le32(data + resultOffset) != 0) return KeyStoreLayout::Invalid;
    const size_t blobLengthOffset = resultOffset + fieldsBeforeLength;
    const size_t blobOffset = blobLengthOffset + 4;
    const size_t available = size - blobOffset;
    const size_t blobBytes = le32(data + blobLengthOffset);
    return blobBytes <= available && available - blobBytes < 4
        ? KeyStoreLayout::Valid : KeyStoreLayout::Invalid;
}

} // namespace iosvm
