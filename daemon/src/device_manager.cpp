// ds4linux::daemon — DeviceManager implementation

#include "ds4linux/device_manager.h"
#include "ds4linux/constants.h"
#include "ds4linux/bridge_server.h"

#include <cerrno>
#include <chrono>
#include <cmath>
#include <cstring>
#include <filesystem>
#include <iostream>
#include <thread>

#include <libevdev/libevdev.h>
#include <fcntl.h>
#include <linux/input.h>
#include <sys/ioctl.h>
#include <unistd.h>

namespace fs = std::filesystem;

namespace {

// HSV → RGB (h: 0..360, s/v: 0..1). Classic sector interpolation.
struct Rgb8 { std::uint8_t r, g, b; };

Rgb8 hsv_to_rgb(float h, float s, float v) {
    const float c  = v * s;
    const float hp = std::fmod(h / 60.0f, 6.0f);
    const float x  = c * (1.0f - std::fabs(std::fmod(hp, 2.0f) - 1.0f));
    const float m  = v - c;
    float r = 0, g = 0, b = 0;
    if      (hp < 1) { r = c; g = x; }
    else if (hp < 2) { r = x; g = c; }
    else if (hp < 3) { g = c; b = x; }
    else if (hp < 4) { g = x; b = c; }
    else if (hp < 5) { r = x; b = c; }
    else             { r = c; b = x; }
    return {
        static_cast<std::uint8_t>((r + m) * 255.0f),
        static_cast<std::uint8_t>((g + m) * 255.0f),
        static_cast<std::uint8_t>((b + m) * 255.0f),
    };
}

} // namespace

namespace ds4linux::daemon {

// U-1 touch forensics: env DS4_TOUCH_TRACE=1 enables [tt] lines on stderr
static bool g_touch_trace = ::getenv("DS4_TOUCH_TRACE") != nullptr;

// ── Conservative input gate ────────────────────────────────────────────────
// Byte offsets inside the packed DS4 HID input report (report id 0x01):
//   buttons+hat block: 4..9 (exact diff — no noise there)
//   axes:              LX@10 LY@11 RX@12 RY@13 L2@14 R2@15 (IMU/ADC noise)
// A report is forwarded when: any button byte changed, OR any axis left
// its deadband (k × its adaptive noise floor), OR the tick elapsed
// (8 ms → ≤125 Hz ceiling). At rest with a still pad the stream stops.
constexpr int    kGateBtnFrom = 4,  kGateBtnTo = 9;   // inclusive
constexpr int    kGateAxFrom  = 10, kGateAxTo  = 15;  // inclusive
constexpr float  kGateNoiseK  = 3.0f;  // deadband = 3× measured noise
constexpr float  kGateMinFloor = 2.0f; // never trust an EMA below this
constexpr long   kGateTickMs  = 8;     // coalescing tick

bool gate_should_send(ControllerSlot& slot, const std::uint8_t* rpt,
                      std::uint8_t len) {
    if (!slot.gate_enabled) return true;
    if (len != slot.last_sent_len) { // first frame after start
        return true;
    }

    // 1) buttons/hat/dpad: exact diff — always significant
    for (int i = kGateBtnFrom; i <= kGateBtnTo; ++i) {
        if (rpt[i] != slot.last_sent[i]) return true;
    }

    // 2) axes: adaptive deadband vs measured noise floor
    bool axis_changed = false;
    for (int a = 0; a < 6; ++a) {
        const int i = kGateAxFrom + a;
        const float d = std::fabs(static_cast<float>(rpt[i]) -
                                  static_cast<float>(slot.last_sent[i]));
        // track the noise floor (EMA over consecutive reports)
        slot.axis_ema[a] = 0.9f * slot.axis_ema[a] + 0.1f * d;
        const float floor_ = std::max(kGateMinFloor, kGateNoiseK * slot.axis_ema[a]);
        if (d > floor_) axis_changed = true;
    }
    if (axis_changed) return true;

    // 3) tick coalescing: keep the link alive at ≤125 Hz even if all is
    //    quiet (report identical to the last sent one)
    const long long now = slot.now_ms();
    if (now - slot.last_send_ms >= kGateTickMs) return true;

    return false;
}

void gate_mark_sent(ControllerSlot& slot, const std::uint8_t* rpt,
                    std::uint8_t len, long long sent_at_ms) {
    std::memcpy(slot.last_sent, rpt, len);
    slot.last_sent_len = len;
    slot.last_send_ms = sent_at_ms;
}


DeviceManager::DeviceManager()  = default;
DeviceManager::~DeviceManager() = default;

long long ControllerSlot::now_ms() const {
    return std::chrono::duration_cast<std::chrono::milliseconds>(
               std::chrono::steady_clock::now().time_since_epoch())
        .count();
}

void DeviceManager::set_conservative_gate(bool on) {
    for (auto& [path, slot] : slots_) slot.gate_enabled = on;
    conservative_ = on;
}

// ── Capability helpers ───────────────────────────────────────────────────────

static auto test_bit = [](const unsigned long* bits, unsigned int bit) -> bool {
    return (bits[bit / (8 * sizeof(unsigned long))] >>
            (bit % (8 * sizeof(unsigned long)))) & 1;
};

/// Check whether the evdev node is the *main gamepad* interface.
static bool is_gamepad_node(int fd) {
    unsigned long evbits[((EV_MAX + 1) + 8 * sizeof(unsigned long) - 1) /
                          (8 * sizeof(unsigned long))] = {};
    if (::ioctl(fd, EVIOCGBIT(0, sizeof(evbits)), evbits) < 0)
        return false;
    if (!test_bit(evbits, EV_KEY) || !test_bit(evbits, EV_ABS))
        return false;

    unsigned long keybits[((KEY_MAX + 1) + 8 * sizeof(unsigned long) - 1) /
                           (8 * sizeof(unsigned long))] = {};
    if (::ioctl(fd, EVIOCGBIT(EV_KEY, sizeof(keybits)), keybits) < 0)
        return false;
    if (!test_bit(keybits, BTN_SOUTH) && !test_bit(keybits, BTN_GAMEPAD))
        return false;

    unsigned long absbits[((ABS_MAX + 1) + 8 * sizeof(unsigned long) - 1) /
                           (8 * sizeof(unsigned long))] = {};
    if (::ioctl(fd, EVIOCGBIT(EV_ABS, sizeof(absbits)), absbits) < 0)
        return false;
    if (!test_bit(absbits, ABS_X))
        return false;

    return true;
}

/// Check if this is a touchpad node (has ABS_MT_POSITION_X + BTN_TOUCH).
static bool is_touchpad_node(int fd) {
    unsigned long evbits[((EV_MAX + 1) + 8 * sizeof(unsigned long) - 1) /
                          (8 * sizeof(unsigned long))] = {};
    if (::ioctl(fd, EVIOCGBIT(0, sizeof(evbits)), evbits) < 0)
        return false;
    if (!test_bit(evbits, EV_ABS) || !test_bit(evbits, EV_KEY))
        return false;

    unsigned long absbits[((ABS_MAX + 1) + 8 * sizeof(unsigned long) - 1) /
                           (8 * sizeof(unsigned long))] = {};
    if (::ioctl(fd, EVIOCGBIT(EV_ABS, sizeof(absbits)), absbits) < 0)
        return false;
    if (!test_bit(absbits, ABS_MT_POSITION_X))
        return false;

    unsigned long keybits[((KEY_MAX + 1) + 8 * sizeof(unsigned long) - 1) /
                           (8 * sizeof(unsigned long))] = {};
    if (::ioctl(fd, EVIOCGBIT(EV_KEY, sizeof(keybits)), keybits) < 0)
        return false;
    if (!test_bit(keybits, BTN_TOUCH))
        return false;

    return true;
}

/// Check if this is a motion sensor node (has ABS_X/Y/Z + ABS_RX/RY/RZ but no keys).
static bool is_motion_node(int fd) {
    unsigned long evbits[((EV_MAX + 1) + 8 * sizeof(unsigned long) - 1) /
                          (8 * sizeof(unsigned long))] = {};
    if (::ioctl(fd, EVIOCGBIT(0, sizeof(evbits)), evbits) < 0)
        return false;
    if (!test_bit(evbits, EV_ABS))
        return false;
    // Motion sensor nodes have NO EV_KEY
    if (test_bit(evbits, EV_KEY))
        return false;

    unsigned long absbits[((ABS_MAX + 1) + 8 * sizeof(unsigned long) - 1) /
                           (8 * sizeof(unsigned long))] = {};
    if (::ioctl(fd, EVIOCGBIT(EV_ABS, sizeof(absbits)), absbits) < 0)
        return false;

    // Must have all 6 axes: X, Y, Z, RX, RY, RZ
    return test_bit(absbits, ABS_X) && test_bit(absbits, ABS_Y) &&
           test_bit(absbits, ABS_Z) && test_bit(absbits, ABS_RX) &&
           test_bit(absbits, ABS_RY) && test_bit(absbits, ABS_RZ);
}

/// Get the physical device path from sysfs for an event node.
/// e.g. /dev/input/event19 → /sys/class/input/event19/device/device
/// Returns the realpath of the parent "device" symlink so we can find siblings.
static std::string get_physical_id(const std::string& evdev_path) {
    // Extract eventN from path
    auto fname = fs::path(evdev_path).filename().string();
    fs::path sysfs = fs::path("/sys/class/input") / fname / "device" / "device";
    try {
        return fs::canonical(sysfs).string();
    } catch (...) {
        return {};
    }
}

// ── Scanning ─────────────────────────────────────────────────────────────────

void DeviceManager::scan() {
    std::cout << "[ds4linux] Scanning /dev/input/ for Sony controllers...\n";

    // First pass: find all Sony event nodes and classify them
    struct NodeInfo {
        std::string path;
        std::string physical_id;
        enum Type { Gamepad, Touchpad, Motion, Other } type;
    };
    std::vector<NodeInfo> nodes;

    for (const auto& entry : fs::directory_iterator("/dev/input")) {
        auto fname = entry.path().filename().string();
        if (fname.rfind("event", 0) != 0) continue;

        int fd = ::open(entry.path().c_str(), O_RDONLY | O_NONBLOCK | O_CLOEXEC);
        if (fd < 0) {
            if (errno == EACCES) {
                static bool perm_warned = false;
                if (!perm_warned) {
                    std::cerr << "[ds4linux] Permission denied on "
                              << entry.path()
                              << " — is the daemon running as root?\n";
                    perm_warned = true;
                }
            }
            continue;
        }

        struct input_id id{};
        if (::ioctl(fd, EVIOCGID, &id) < 0) {
            ::close(fd);
            continue;
        }

        bool vid_match = (id.vendor == kVidSony);
        bool pid_match = (id.product == kPidDS4v1 || id.product == kPidDS4v2 ||
                          id.product == kPidDualSense || id.product == kPidDualSenseEdge);

        if (vid_match && pid_match) {
            char name_buf[256] = {};
            ::ioctl(fd, EVIOCGNAME(sizeof(name_buf)), name_buf);

            // Skip our own virtual devices using the custom phys string
            char phys_buf[256] = {};
            if (::ioctl(fd, EVIOCGPHYS(sizeof(phys_buf)), phys_buf) >= 0) {
                std::string dev_phys(phys_buf);
                if (dev_phys == "ds4linux/virtual") {
                    ::close(fd);
                    continue;
                }
            }

            // Skip the GADGET DS4 (E3): the gadget-shim raises a real USB
            // device 054c:09cc on dummy_hcd — same VID/PID family as physical
            // pads. Grabbing it creates an input loop (gadget reads itself).
            // Marker: the canonical sysfs path contains "dummy_hcd".
            auto phys_path = get_physical_id(entry.path().string());
            if (phys_path.find("dummy_hcd") != std::string::npos) {
                ::close(fd);
                continue;
            }

            NodeInfo::Type type = NodeInfo::Other;
            if (is_gamepad_node(fd))       type = NodeInfo::Gamepad;
            else if (is_touchpad_node(fd)) type = NodeInfo::Touchpad;
            else if (is_motion_node(fd))   type = NodeInfo::Motion;

            auto phys_id = get_physical_id(entry.path().string());

            const char* type_str = "other";
            if (type == NodeInfo::Gamepad)  type_str = "gamepad";
            if (type == NodeInfo::Touchpad) type_str = "touchpad";
            if (type == NodeInfo::Motion)   type_str = "motion";

            std::cout << "[ds4linux] Found " << type_str << ": "
                      << entry.path() << " (" << name_buf << ")"
                      << " phys=" << phys_id << "\n";

            nodes.push_back({entry.path().string(), phys_id, type});
        }

        ::close(fd);
    }

    // Second pass: for each gamepad node, find its sibling touchpad & motion
    int opened = 0;
    for (const auto& gp : nodes) {
        if (gp.type != NodeInfo::Gamepad) continue;
        if (slots_.count(gp.path)) continue; // already open

        std::string tp_path, mo_path;
        for (const auto& n : nodes) {
            if (n.physical_id == gp.physical_id && n.path != gp.path) {
                if (n.type == NodeInfo::Touchpad && tp_path.empty()) tp_path = n.path;
                if (n.type == NodeInfo::Motion   && mo_path.empty()) mo_path = n.path;
            }
        }

        std::cout << "[ds4linux] Opening controller group:\n"
                  << "  gamepad:  " << gp.path << "\n"
                  << "  touchpad: " << (tp_path.empty() ? "(not found)" : tp_path) << "\n"
                  << "  motion:   " << (mo_path.empty() ? "(not found)" : mo_path) << "\n";

        open_slot(gp.path);

        // Attach touchpad & motion to the slot
        auto it = slots_.find(gp.path);
        if (it != slots_.end()) {
            it->second.touchpad_path = tp_path;
            it->second.motion_path   = mo_path;

            if (!tp_path.empty()) {
                try {
                    it->second.physical_touchpad =
                        std::make_unique<InputDevice>(tp_path, /*grab=*/true);
                    if (!bridge_) // no uinput ghost in bridge mode
                        it->second.virtual_touchpad =
                            std::make_unique<VirtualTouchpad>();
                    std::cout << "[ds4linux] Touchpad active: " << tp_path << "\n";
                } catch (const std::exception& ex) {
                    std::cerr << "[ds4linux] Could not open touchpad "
                              << tp_path << ": " << ex.what() << "\n";
                }
            }

            if (!mo_path.empty()) {
                try {
                    // Bridge mode: no motion uinput ghost either — the DS4
                    // report carries no IMU bytes (same as the uhid path).
                    if (!bridge_) {
                        it->second.physical_motion =
                            std::make_unique<InputDevice>(mo_path, /*grab=*/true);
                        it->second.virtual_motion =
                            std::make_unique<VirtualMotion>();
                        std::cout << "[ds4linux] Motion sensors active: "
                                  << mo_path << "\n";
                    }
                } catch (const std::exception& ex) {
                    std::cerr << "[ds4linux] Could not open motion "
                              << mo_path << ": " << ex.what() << "\n";
                }
            }

            ++opened;
        }
    }

    if (bridge_) bridge_announce_slots();

    std::cout << "[ds4linux] Scan complete — " << opened
              << " controller(s) found, " << slots_.size()
              << " slot(s) opened.\n";
}

// ── Hotplug ──────────────────────────────────────────────────────────────────

void DeviceManager::on_device_added(const std::string& evdev_path) {
    if (slots_.count(evdev_path)) return;
    open_slot(evdev_path);
}

void DeviceManager::on_device_removed(const std::string& evdev_path) {
    close_slot(evdev_path);
}

// ── Translate loop ───────────────────────────────────────────────────────────

void DeviceManager::translate_events() {
    // The translation strategy for the UHID path:
    //   1. Read evdev events from the physical DualSense (hid-playstation driver).
    //   2. Accumulate them into the per-slot DS4InputState.
    //   3. On SYN_REPORT, pack the state into a DS4 HID input report and
    //      dispatch it to the kernel via UHID_INPUT2.
    //
    // Physical DualSense evdev codes (hid-playstation):
    //   BTN_SOUTH=Cross, BTN_EAST=Circle, BTN_NORTH=Triangle, BTN_WEST=Square
    //   BTN_TL=L1, BTN_TR=R1, BTN_TL2=L2btn, BTN_TR2=R2btn
    //   BTN_SELECT=Share/Create, BTN_START=Options
    //   BTN_THUMBL=L3, BTN_THUMBR=R3, BTN_MODE=PS
    //   ABS_X=LX, ABS_Y=LY, ABS_RX=RX, ABS_RY=RY
    //   ABS_Z=L2 (analog), ABS_RZ=R2 (analog)
    //   ABS_HAT0X=D-pad X, ABS_HAT0Y=D-pad Y

    for (auto& [path, slot] : slots_) {
        // ── Gamepad events (physical → DS4 HID report) ──────────────────
        if (slot.physical && (slot.virtual_dev || bridge_)) {
            bool ok = slot.physical->read_events(
                [&](std::uint16_t type, std::uint16_t code, std::int32_t value) {
                    auto& s = slot.ds4_state;

                    if (type == EV_ABS) {
                        switch (code) {
                        case ABS_X:     s.lx = static_cast<std::uint8_t>(value); break;
                        case ABS_Y:     s.ly = static_cast<std::uint8_t>(value); break;
                        case ABS_RX:    s.rx = static_cast<std::uint8_t>(value); break;
                        case ABS_RY:    s.ry = static_cast<std::uint8_t>(value); break;
                        case ABS_Z:     s.l2 = static_cast<std::uint8_t>(value); break;
                        case ABS_RZ:    s.r2 = static_cast<std::uint8_t>(value); break;
                        case ABS_HAT0X: s.hat_x = value; break;
                        case ABS_HAT0Y: s.hat_y = value; break;
                        default: break;
                        }
                    } else if (type == EV_KEY) {
                        bool pressed = (value != 0);
                        switch (code) {
                        case BTN_WEST:   s.square   = pressed; break; // Square
                        case BTN_SOUTH:  s.cross    = pressed; break; // Cross
                        case BTN_EAST:   s.circle   = pressed; break; // Circle
                        case BTN_NORTH:  s.triangle = pressed; break; // Triangle
                        case BTN_TL:     s.l1       = pressed; break; // L1
                        case BTN_TR:     s.r1       = pressed; break; // R1
                        case BTN_TL2:    s.l2_btn   = pressed; break; // L2 digital
                        case BTN_TR2:    s.r2_btn   = pressed; break; // R2 digital
                        case BTN_SELECT: s.share    = pressed; break; // Share/Create
                        case BTN_START:  s.options  = pressed; break; // Options
                        case BTN_THUMBL: s.l3       = pressed; break; // L3
                        case BTN_THUMBR: s.r3       = pressed; break; // R3
                        case BTN_MODE:   s.ps       = pressed; break; // PS
                        default: break;
                        }
                    } else if (type == EV_SYN && code == SYN_REPORT) {
                        // Flush: pack accumulated state and send HID report
                        if (bridge_) {
                            std::uint8_t rpt[64];
                            VirtualDevice::pack_input_report(
                                s, rpt, slot.bridge_frame_ctr, slot.bridge_touch_ctr);
                            if (gate_should_send(slot, rpt, sizeof(rpt))) {
                                bridge_->send_input(rpt);
                                gate_mark_sent(slot, rpt, sizeof(rpt), slot.now_ms());
                            }
                        } else {
                            slot.virtual_dev->send_report(s);
                        }
                    }
                }
            );
            if (!ok) {
                std::cerr << "[ds4linux] Device disconnected: " << path << "\n";
            }
        }

        // ── UHID output events (rumble/LED from applications → physical) ─
        // Bridge mode: output arrives from the bridge socket instead.
        if (slot.virtual_dev && slot.physical) {
            auto out = slot.virtual_dev->process_output();
            if (out.heavy >= 0) {
                slot.physical->set_rumble(
                    static_cast<std::uint8_t>(out.heavy),
                    static_cast<std::uint8_t>(out.light));
            }
            if (out.led_changed) {
                slot.physical->set_lightbar(out.led_r, out.led_g, out.led_b);
            }
        }

        // ── Touchpad events ──────────────────────────────────────────────
        // uhid path: pass through via uinput + push report.
        // bridge path: accumulate into ds4_state + push INPUT frame only.
        if (slot.physical_touchpad) {
            slot.physical_touchpad->read_events(
                [&](std::uint16_t type, std::uint16_t code, std::int32_t value) {
                    auto& s = slot.ds4_state;

                    // Accumulate per-slot touch state for the DS4 HID report.
                    // MT protocol type B: events arrive for the CURRENT slot
                    // (ABS_MT_SLOT switches it); two slots max (DS4 protocol
                    // carries two points, bytes 35-38 / 39-42).
                    static thread_local int cur_slot = 0;
                    if (type == EV_ABS) {
                        switch (code) {
                        case ABS_MT_SLOT:
                            cur_slot = (value >= 0 && value <= 1) ? value : 0;
                            break;
                        case ABS_MT_POSITION_X:
                            // DS5 sensor 0..1919 == DS4 field — pass through
                            s.touch[cur_slot].x = static_cast<std::uint16_t>(value & 0x0FFF);
                            break;
                        case ABS_MT_POSITION_Y:
                            // DS5 sensor Y is 0..1079; the DS4 report field
                            // (and hid-playstation DS4 node) is 0..941 —
                            // rescale, else vertical drifts and jumps
                            s.touch[cur_slot].y = static_cast<std::uint16_t>(
                                (static_cast<std::int64_t>(value < 0 ? 0 : value)
                                 * 941 + 539) / 1079);
                            break;
                        case ABS_MT_TRACKING_ID:
                            if (g_touch_trace) std::cerr << "[tt] TRACKING_ID slot=" << cur_slot << " id=" << value << std::endl;
                            // Trust ONLY BTN_TOUCH for the all-fingers-up edge
                            // (sensor emits id=-1 before BTN_TOUCH=0 and the
                            // next id before BTN_TOUCH=1). Per slot: id>=0
                            // marks the slot occupied while any touch is down.
                            s.touch[cur_slot].id = static_cast<std::uint8_t>(value & 0x7F);
                            s.touch[cur_slot].occupied = (value >= 0);
                            break;
                        }
                    } else if (type == EV_KEY) {
                        if (code == BTN_TOUCH) {
                            if (g_touch_trace) std::cerr << "[tt] BTN_TOUCH " << value << std::endl;
                            s.touch_down = (value != 0);
                            if (!s.touch_down) {
                                s.touch[0].occupied = false;
                                s.touch[1].occupied = false;
                            }
                        }
                        else if (code == BTN_LEFT)  s.touchpad     = (value != 0); // touchpad click
                    }

                    if (type == EV_SYN) {
                        // Push a report immediately: touch motion must reach
                        // the game without waiting for gamepad-node activity.
                        if (bridge_) {
                            std::uint8_t rpt[64];
                            VirtualDevice::pack_input_report(
                                s, rpt, slot.bridge_frame_ctr, slot.bridge_touch_ctr);
                            bridge_->send_input(rpt);
                        } else {
                            slot.virtual_touchpad->syn();
                            if (slot.virtual_dev) slot.virtual_dev->send_report(s);
                        }
                    } else if (!bridge_) {
                        slot.virtual_touchpad->emit(type, code, value);
                    }
                }
            );
        }

        // ── Motion events (uinput passthrough — uhid path only) ─────────
        if (slot.physical_motion && slot.virtual_motion) {
            slot.physical_motion->read_events(
                [&](std::uint16_t type, std::uint16_t code, std::int32_t value) {
                    if (type == EV_SYN) {
                        slot.virtual_motion->syn();
                    } else {
                        slot.virtual_motion->emit(type, code, value);
                    }
                }
            );
        }
    }
}

// ── Profile ──────────────────────────────────────────────────────────────────

void DeviceManager::set_profile(const std::string& evdev_path, const Profile& p) {
    auto it = slots_.find(evdev_path);
    if (it == slots_.end()) return;
    it->second.profile = p;

    // Apply lightbar immediately
    it->second.physical->set_lightbar(p.lightbar_color.r,
                                      p.lightbar_color.g,
                                      p.lightbar_color.b);
}

// ── Internal ─────────────────────────────────────────────────────────────────

void DeviceManager::open_slot(const std::string& evdev_path) {
    try {
        ControllerSlot slot;
        slot.evdev_path = evdev_path;
        slot.gate_enabled = conservative_; // inherit the daemon-level flag
        slot.physical   = std::make_unique<InputDevice>(evdev_path, /*grab=*/true);
        if (!bridge_) // gadget-bridge mode: no uhid device, input goes to socket
            slot.virtual_dev = std::make_unique<VirtualDevice>();

        std::cout << "[ds4linux] Opened controller: "
                  << slot.physical->name()
                  << " @ " << evdev_path
                  << (bridge_ ? " (bridge mode)\n" : "\n");

        // Apply default lightbar color (uhid path only — in bridge mode the
        // game owns the lightbar through the gadget output path).
        if (!bridge_) {
            slot.physical->set_lightbar(slot.profile.lightbar_color.r,
                                        slot.profile.lightbar_color.g,
                                        slot.profile.lightbar_color.b);
        }

        slots_.emplace(evdev_path, std::move(slot));
    } catch (const std::exception& ex) {
        std::cerr << "[ds4linux] Could not open " << evdev_path << ": "
                  << ex.what() << "\n";
    }
}

void DeviceManager::close_slot(const std::string& evdev_path) {
    // Bridge thread may be walking the slots from apply_bridge_output — the
    // mutex makes slot teardown atomic against it.
    std::lock_guard<std::mutex> lk(bridge_out_mtx_);
    if (bridge_ && slots_.count(evdev_path)) bridge_->send_pad_gone();
    slots_.erase(evdev_path);
}

// ── Gadget bridge (E3) ───────────────────────────────────────────────────────

void DeviceManager::apply_bridge_output(const std::uint8_t* data, std::size_t len) {
    // DS4 USB Output Report 0x05 (same decode as the UHID_OUTPUT handler):
    //   [0]=0x05 [1]=valid_flag0 [2]=valid_flag1
    //   [4]=right/weak motor [5]=left/strong motor [6..8]=LED RGB
    if (len < 9 || data[0] != 0x05) return;
    const std::uint8_t flags = data[1];
    static const bool trace_output = std::getenv("DS4_TRACE_OUTPUT") != nullptr;
    if (trace_output) {
        std::cout << "[bridge] OUTPUT flags=0x" << std::hex << int(flags)
                  << std::dec << " weak=" << int(data[4])
                  << " strong=" << int(data[5])
                  << " rgb=" << int(data[6]) << "," << int(data[7])
                  << "," << int(data[8]) << "\n";
    }

    std::lock_guard<std::mutex> lk(bridge_out_mtx_);
    for (auto& [path, slot] : slots_) {
        if (!slot.physical) continue;

        // Lazy output (conservative profile): skip identical reports and
        // enforce a 16 ms minimum interval — many games re-send the same
        // output state at ~5 Hz for no effect.
        if (conservative_) {
            if (len <= sizeof(slot.last_out) &&
                std::memcmp(slot.last_out, data, len) == 0 &&
                slot.now_ms() - slot.last_out_ms < 250) {
                break; // identical and recent enough — nothing to do
            }
            if (slot.now_ms() - slot.last_out_ms < 16) {
                break; // too soon after the previous transmission
            }
            std::memcpy(slot.last_out, data, len);
            slot.last_out_len = len;
            slot.last_out_ms  = slot.now_ms();
        }

        if (flags & 0x01) {
            slot.physical->set_rumble(data[5], data[4]); // heavy, light
        }
        if (flags & 0x02) {
            slot.physical->set_lightbar(data[6], data[7], data[8]);
        }
        break; // single-pad v0.2: first slot wins
    }
}

void DeviceManager::bridge_announce_slots() {
    if (!bridge_) return;
    for (auto& [path, slot] : slots_) {
        if (!slot.physical) continue;
        auto mac = slot.physical->mac();
        bridge_->send_pad_info(slot.physical->connection() == ConnectionType::USB,
                               mac.data());
        // Init indicator (three beats): (1) light rumble touch, (2) smooth
        // HSV hue sweep red→blue — ONE combined output report per frame via
        // stage/flush (a report per setter flickers), (3) hard rumble hit
        // as the final "ready" cue. The game recolors/overrides with its
        // first SET_REPORT anyway.
        slot.physical->set_rumble(40, 40);
        for (int i = 0; i <= 60; ++i) {
            const float t   = static_cast<float>(i) / 60.0f;
            const float hue = 240.0f * t; // 0°(red) → 240°(blue)
            const auto rgb = hsv_to_rgb(hue, 1.0f, 1.0f);
            const auto rum = static_cast<std::uint8_t>(40.0f * (1.0f - t));
            slot.physical->stage_lightbar(rgb.r, rgb.g, rgb.b);
            slot.physical->stage_rumble(rum, rum);
            slot.physical->flush_output();
            std::this_thread::sleep_for(std::chrono::milliseconds(50));
        }
        // Hard hit: full rumble ~200 ms, then silence.
        slot.physical->stage_rumble(255, 255);
        slot.physical->flush_output();
        std::this_thread::sleep_for(std::chrono::milliseconds(200));
        slot.physical->stage_rumble(0, 0);
        slot.physical->flush_output();
    }
}

} // namespace ds4linux::daemon
