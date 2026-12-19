#include "d10ap_sep_keystore.h"
#include <cassert>

int main() {
    using namespace iosvm;
    VirtualSepKey key{};
    key[0] = 1;
    VirtualSystemBag bag, loaded;
    uint8_t packet[164]{72}, reply[148]{};
    packet[20] = packet[80] = 1;
    size_t length = 0;
    auto call = [&](int op, size_t size) {
        unsigned char digest[32];
        SHA256(packet+20, size-20, digest);
        std::memcpy(packet+4, digest, 16);
        length = 0;
        return keyStoreRequestError(op, packet, size, &bag, &key, reply, &length);
    };
    std::memset(packet+92, 255, 4);
    assert(call(1,100) == 0 && length == 84 && reply[80] == 1);
    assert(call(1,100) != 0);
    packet[88] = 1;
    assert(call(2,92) == 0 && length == 148 && reply[80] == 64);
    VirtualSystemBag::Blob blob{};
    std::memcpy(blob.data(), reply+84, blob.size());
    auto plist = bag.encode(blob);
    assert(loaded.restore(key, plist));
    loaded.reset();
    key[1]++;
    assert(!loaded.restore(key, plist));
    key[1]--;
    plist[60] ^= 1;
    assert(!loaded.restore(key, plist));
    bag.reset();
    packet[88] = 64;
    std::memcpy(packet+92, blob.data(), blob.size());
    assert(call(3,156) == 0 && length == 84);
}
