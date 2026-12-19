#pragma once

#include <cstddef>
#include <cstdint>

namespace iosvm {

constexpr uint8_t kD10KeyStoreStateSelector = 0x04;

// Validate only the wire layout consumed by the 15G77 selector 0x04 codec.
// A well-formed request says nothing about the existence or state of a keybag.
inline bool hasD10KeyStoreStateRequestLayout(const uint8_t* data, size_t size) {
    constexpr size_t contextBytes = 72;
    // Context length, context, result, u64 argument, two u32 arguments,
    // then a length-prefixed byte array padded to a multiple of four bytes.
    constexpr size_t resultOffset = 4 + contextBytes;
    constexpr size_t blobLengthOffset = resultOffset + 4 + 8 + 4 + 4;
    constexpr size_t blobOffset = blobLengthOffset + 4;
    if (!data || size < blobOffset) return false;
    auto le32 = [](const uint8_t* p) {
        return uint32_t{p[0]} | (uint32_t{p[1]} << 8) |
               (uint32_t{p[2]} << 16) | (uint32_t{p[3]} << 24);
    };
    if (le32(data) != contextBytes || le32(data + resultOffset) != 0) return false;
    const size_t available = size - blobOffset;
    const size_t blobBytes = le32(data + blobLengthOffset);
    return (available % 4 == 0) && blobBytes <= available && available - blobBytes < 4;
}

} // namespace iosvm
