#pragma once
#include "hfs_data_seed.h"
#include <cerrno>
#include <fcntl.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>
#include <string>

namespace iosvm {

// The synthesized second GPT partition only. Never open a device node or
// replace an existing image on failure. The directory lock spans the VM run.
class RestoreVolume {
    int dir_ = -1, fd_ = -1;
    static constexpr char name[] = "data-v1.hfs";
    // A missing disk after a successful publication is not a fresh restore.
    static constexpr char marker[] = "data-v1.ready";
    bool markReady() const {
        int fd = openat(dir_, marker, O_CREAT | O_EXCL | O_WRONLY | O_NOFOLLOW | O_CLOEXEC, 0600);
        if (fd < 0) return errno == EEXIST;
        const bool ok = fsync(fd) == 0;
        return ::close(fd) == 0 && ok && fsync(dir_) == 0;
    }
public:
    static constexpr uint64_t size = 1ULL << 30;
    RestoreVolume() = default;
    RestoreVolume(const RestoreVolume&) = delete;
    ~RestoreVolume() { close(); }

    bool close() {
        bool ok = sync();
        if (fd_ >= 0 && ::close(fd_) != 0) ok = false;
        if (dir_ >= 0) ::close(dir_);
        fd_ = dir_ = -1;
        return ok;
    }

    bool sync() const { return fd_ < 0 || ::fsync(fd_) == 0; }

    template<class Initialize, class Reload>
    bool open(const std::string& path, bool allowCreate, Initialize initialize, Reload reload) {
        if (!close()) return false;
        dir_ = ::open(path.c_str(), O_DIRECTORY | O_NOFOLLOW | O_RDONLY | O_CLOEXEC);
        struct stat st{};
        if (dir_ < 0 || fstat(dir_, &st) || st.st_uid != geteuid() || (st.st_mode & 077) ||
            flock(dir_, LOCK_EX | LOCK_NB)) return false;
        if (fstatat(dir_, name, &st, AT_SYMLINK_NOFOLLOW) == 0) {
            if (!S_ISREG(st.st_mode) || st.st_uid != geteuid() || st.st_nlink != 1 ||
                (st.st_mode & 077) || st.st_size != size) return false;
            fd_ = openat(dir_, name, O_RDWR | O_NOFOLLOW | O_CLOEXEC);
            return fd_ >= 0 && reload(fd_) && markReady();
        }
        if (!allowCreate || errno != ENOENT ||
            fstatat(dir_, marker, &st, AT_SYMLINK_NOFOLLOW) == 0 || errno != ENOENT) return false;
        constexpr char tmp[] = "data-v1.staging";
        if (unlinkat(dir_, tmp, 0) && errno != ENOENT) return false;
        fd_ = openat(dir_, tmp, O_CREAT | O_EXCL | O_RDWR | O_NOFOLLOW | O_CLOEXEC, 0600);
        if (fd_ < 0 || ftruncate(fd_, size)) return false;
        for (const auto& word : kHfsDataSeed) {
            uint32_t be = __builtin_bswap32(word.value);
            if (pwrite(fd_, &be, sizeof(be), word.offset) != sizeof(be)) return false;
        }
        return initialize(fd_) && sync() && renameat(dir_, tmp, dir_, name) == 0 && fsync(dir_) == 0 && markReady();
    }

    bool read(uint64_t off, uint8_t* dst, size_t len) const {
        return off <= size && len <= size-off && pread(fd_, dst, len, off) == ssize_t(len);
    }

    bool write(uint64_t off, const uint8_t* src, size_t len) const {
        return off <= size && len <= size-off && pwrite(fd_, src, len, off) == ssize_t(len);
    }
};
} // namespace iosvm
