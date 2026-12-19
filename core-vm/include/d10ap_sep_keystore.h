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
    size_t blobLengthOffset;
    switch (selector) {
        case 1: // create (0x6962394)
        case 4: // state (0x69629e4)
            blobLengthOffset = 96;
            break;
        case 3: // 0x69627dc
            blobLengthOffset = 88;
            break;
        default:
            return KeyStoreLayout::Unknown;
    }
    constexpr size_t contextBytes = 72;
    constexpr size_t resultOffset = 4 + contextBytes;
    const size_t blobOffset = blobLengthOffset + 4;
    if (!data || size < blobOffset) return KeyStoreLayout::Invalid;
    auto le32 = [](const uint8_t* p) {
        return uint32_t{p[0]} | (uint32_t{p[1]} << 8) |
               (uint32_t{p[2]} << 16) | (uint32_t{p[3]} << 24);
    };
    if (le32(data) != contextBytes || le32(data + resultOffset) != 0) return KeyStoreLayout::Invalid;
    const size_t available = size - blobOffset;
    const size_t blobBytes = le32(data + blobLengthOffset);
    return (available % 4 == 0) && blobBytes <= available && available - blobBytes < 4
        ? KeyStoreLayout::Valid : KeyStoreLayout::Invalid;
}

} // namespace iosvm
