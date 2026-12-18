#pragma once

#include <array>
#include <cstdint>

namespace iosvm {

// Only the D10 AP side of the SEP ROM mailbox is modeled here. The
// firmware, protected execution environment and keystore are separate.
struct D10ApSepRom {
    static constexpr uint32_t kMaskSet = 0x4000;
    static constexpr uint32_t kMaskClear = 0x4004;
    static constexpr uint32_t kTxControl = 0x4008;
    static constexpr uint32_t kTxLow = 0x4010;
    static constexpr uint32_t kTxHigh = 0x4014;
    static constexpr uint32_t kRxControl = 0x4020;
    static constexpr uint32_t kRxLow = 0x4038;
    static constexpr uint32_t kRxHigh = 0x403c;

    static constexpr uint32_t kEnabled = 1U;
    static constexpr uint32_t kEmpty = 1U << 17;
    static constexpr uint32_t kRxNonEmptyMask = 1U << 12;
    static constexpr uint8_t kRomEndpoint = 0xff;
    static constexpr uint8_t kPing = 1;
    static constexpr uint8_t kGetStatus = 2;
    static constexpr uint8_t kBootTz0 = 5;
    static constexpr uint8_t kAck = 101;
    static constexpr uint8_t kAckStatus = 102;
    static constexpr uint32_t kWaitingInRom = 1;

    static bool handles(uint64_t offset, uint8_t bytes) {
        if (bytes == 8) return offset == kTxLow || offset == kRxLow;
        if (bytes != 4) return false;
        switch (offset) {
            case kMaskSet: case kMaskClear: case kTxControl:
            case kTxLow: case kTxHigh: case kRxControl: case kRxLow: case kRxHigh:
                return true;
        }
        return false;
    }

    enum class WriteResult { Register, RomReply, Unsupported, QueueFull };

    WriteResult write(uint64_t offset, uint64_t value, uint8_t bytes) {
        if (!handles(offset, bytes)) return WriteResult::Register;
        switch (offset) {
            case kMaskSet: interruptMask |= static_cast<uint32_t>(value); break;
            case kMaskClear: interruptMask &= ~static_cast<uint32_t>(value); break;
            case kTxControl: txControl = static_cast<uint32_t>(value) & kEnabled; break;
            case kRxControl: rxControl = static_cast<uint32_t>(value) & kEnabled; break;
            case kTxLow:
                if (bytes == 8) return command(value);
                txLow = static_cast<uint32_t>(value);
                break;
            case kTxHigh:
                return command((value << 32U) | txLow);
        }
        return WriteResult::Register;
    }

    uint64_t read(uint64_t offset, uint8_t bytes) {
        if (!handles(offset, bytes)) return 0;
        switch (offset) {
            case kTxControl: return txControl | kEmpty; // ROM commands consumed synchronously
            case kRxControl: return rxControl | (queued == 0 ? kEmpty : 0U);
            case kRxLow:
                if (queued == 0) return 0;
                rxLatch = replies[head];
                head = (head + 1U) % replies.size();
                --queued;
                return bytes == 4 ? static_cast<uint32_t>(rxLatch) : rxLatch;
            case kRxHigh: return rxLatch >> 32U;
        }
        return 0;
    }

    bool irqAsserted() const {
        return queued != 0 && (interruptMask & kRxNonEmptyMask) == 0;
    }

    bool valid() const {
        return head < replies.size() && queued <= replies.size() &&
               (txControl & ~kEnabled) == 0 && (rxControl & ~kEnabled) == 0;
    }

    static uint8_t endpoint(uint64_t message) { return static_cast<uint8_t>(message); }
    static uint8_t opcode(uint64_t message) { return static_cast<uint8_t>(message >> 16U); }
    uint64_t lastCommand() const { return lastCommand_; }

private:
    WriteResult command(uint64_t message) {
        lastCommand_ = message;
        const auto op = opcode(message);
        if (endpoint(message) != kRomEndpoint || (op != kPing && op != kGetStatus)) {
            return WriteResult::Unsupported;
        }
        if (queued == replies.size()) return WriteResult::QueueFull;
        const uint64_t kind = op == kPing ? kAck : kAckStatus;
        const uint64_t data = op == kPing ? 0U : kWaitingInRom;
        replies[(head + queued) % replies.size()] = (message & 0xffffU) | (kind << 16U) | (data << 32U);
        ++queued;
        return WriteResult::RomReply;
    }

    uint64_t lastCommand_ = 0;
    std::array<uint64_t, 16> replies{};
    uint64_t rxLatch = 0;
    uint32_t interruptMask = 0;
    uint32_t txControl = 0;
    uint32_t rxControl = 0;
    uint32_t txLow = 0;
    uint32_t head = 0;
    uint32_t queued = 0;
};

} // namespace iosvm
