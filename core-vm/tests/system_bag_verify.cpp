#include "d10ap_sep_keystore.h"
#include "system_bag_volume.h"
#include <cassert>
#include <filesystem>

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
    packet[80] = 2;
    assert(call(0x1b, 88) == 0 && length == 80);
    assert(call(2, 92) == -3);
    packet[80] = 1;
    assert(call(2, 92) == 0 && length == 148);
    assert(call(0x1b, 92) == -13);
    assert(call(0x1b, 88) == 0 && length == 80);
    assert(call(2, 92) == -3);
    packet[88] = 0;
    assert(call(4, 100) == 0 && length == 92);
    auto plist = bag.encode(blob);
    // Reopen the actual seeded disk with a fresh key store. Losing the
    // binding key or damaging the saved blob must not call init again.
    char path[] = "/tmp/bag-XXXXXX";
    assert(mkdtemp(path));
    RestoreVolume volume;
    int creates = 0;
    auto init = [&](int fd) {
        ++creates;
        return bag_volume::install(fd, plist);
    };
    auto reload = [&](int fd) { return bag_volume::reload(fd, loaded, key); };
    assert(volume.open(path, true, init, reload));
    assert(volume.close());
    assert(volume.open(path, true, init, reload));
    VirtualSystemBag::Blob saved{};
    assert(loaded.save(VirtualSystemBag::system, saved) && saved == blob);
    loaded.reset();
    key[1]++;
    assert(!volume.open(path, true, init, reload));
    key[1]--;
    assert(volume.open(path, true, init, reload));
    assert(volume.write(bag_volume::block * 4096, key.data(), 1));
    loaded.reset();
    assert(!volume.open(path, true, init, reload));
    assert(!loaded.active() && creates == 1);
    assert(volume.close());
    std::filesystem::remove_all(path);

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
