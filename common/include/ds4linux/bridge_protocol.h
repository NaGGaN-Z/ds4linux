#pragma once
// ds4linux — gadget bridge protocol (daemon ↔ gadget-shim, E3 Phase 2)
//
// Spec: proton-ds/docs/gadget-bridge-spec.md
// Wire: AF_UNIX SOCK_STREAM, frame = [uint32 LE length][uint8 type][data]
//       length counts type + data. Binary payload, latest-state semantics.

#include <cstdint>
#include <cstring>
#include <vector>

namespace ds4linux::bridge {

enum class FrameType : std::uint8_t {
    Input    = 0x01, // D→S, 64 B: final DS4 USB input report (report ID 0x01)
    Output   = 0x02, // S→D, raw DS4 output report (id 0x05) as received on ep2
    PadInfo  = 0x03, // D→S, [u8 transport (0=USB,1=BT)][6 B MAC]
    PadGone  = 0x04, // D→S, —
    GetCalib = 0x05, // S→D, — (bonus, not in MVP)
    Calib    = 0x06, // D→S, DS4 0x02 layout blob (bonus)
};

[[nodiscard]] inline std::vector<std::uint8_t>
encode_frame(FrameType t, const std::uint8_t* data, std::size_t len) {
    std::vector<std::uint8_t> out(4 + 1 + len);
    const std::uint32_t l = static_cast<std::uint32_t>(1 + len);
    out[0] = static_cast<std::uint8_t>(l & 0xFF);
    out[1] = static_cast<std::uint8_t>((l >> 8) & 0xFF);
    out[2] = static_cast<std::uint8_t>((l >> 16) & 0xFF);
    out[3] = static_cast<std::uint8_t>((l >> 24) & 0xFF);
    out[4] = static_cast<std::uint8_t>(t);
    if (len) std::memcpy(out.data() + 5, data, len);
    return out;
}

// Decode one complete frame from `buf`. Returns frame type and copies payload
// to `out`; erases consumed bytes. Returns false when no full frame is buffered.
inline bool decode_frame(std::vector<std::uint8_t>& buf, FrameType& type,
                         std::vector<std::uint8_t>& out) {
    if (buf.size() < 5) return false;
    std::uint32_t len = buf[0] | (buf[1] << 8) | (buf[2] << 16) |
                        (static_cast<std::uint32_t>(buf[3]) << 24);
    if (len < 1 || len > 4096) { // protocol violation: drop everything
        buf.clear();
        return false;
    }
    if (buf.size() < 4u + len) return false;
    type = static_cast<FrameType>(buf[4]);
    out.assign(buf.begin() + 5, buf.begin() + 4 + len);
    buf.erase(buf.begin(), buf.begin() + 4 + len);
    return true;
}

} // namespace ds4linux::bridge
