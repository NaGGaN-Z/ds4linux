#pragma once
// ds4linux::daemon — Device manager: orchestrates physical → virtual mapping

#include "ds4linux/input_device.h"
#include "ds4linux/virtual_device.h"

#include <ds4linux/profile.h>

#include <cstdint>
#include <memory>
#include <mutex>
#include <string>
#include <unordered_map>

namespace ds4linux::daemon {

class BridgeServer;

/// Holds the state for a single controller slot.
struct ControllerSlot {
    // Physical input devices (one per event node)
    std::unique_ptr<InputDevice>   physical;          // gamepad (sticks/buttons)
    std::unique_ptr<InputDevice>   physical_touchpad; // touchpad
    std::unique_ptr<InputDevice>   physical_motion;   // motion sensors

    // Virtual output devices (skipped entirely in gadget-bridge mode)
    std::unique_ptr<VirtualDevice>   virtual_dev;
    std::unique_ptr<VirtualTouchpad> virtual_touchpad;
    std::unique_ptr<VirtualMotion>   virtual_motion;

    // Accumulated DS4 gamepad state (packed into HID report on SYN_REPORT)
    DS4InputState ds4_state;

    // Bridge-mode per-session serializer counters
    std::uint8_t bridge_frame_ctr = 0;
    std::uint8_t bridge_touch_ctr = 0;

    // ── Conservative gate state (freeze-mitigation profile) ──────────
    // Gates HID input reports forwarded over the BT bridge: forward on
    // meaningful change (buttons exact, sticks/triggers deadband) or on
    // the fixed tick; at rest the stream drops to ~0 instead of a flat
    // 250 Hz metronome. See ROADMAP "conservative profile".
    bool        gate_enabled   = false;  // set per daemon flag
    // last report actually SENT to the bridge (for diffing)
    std::uint8_t  last_sent[64] = {};
    std::uint8_t  last_sent_len = 0;
    // adaptive noise floor: per-byte EMA of |delta| between consecutive
    // incoming reports (only for stick/axis bytes; buttons use exact diff)
    float       axis_ema[6]    = {};    // LX,LY,RX,RY,L2,R2
    // timestamp of the last forwarded report (monotonic, ms)
    long long   last_send_ms   = 0;
    long long   now_ms() const;

    // lazy-output gate state (conservative profile)
    std::uint8_t  last_out[32] = {};
    std::uint8_t  last_out_len = 0;
    long long     last_out_ms  = 0;

        Profile     profile;
    std::string evdev_path;          // gamepad event node path
    std::string touchpad_path;       // touchpad event node path (if found)
    std::string motion_path;         // motion event node path (if found)
};

/// Manages discovery, hotplug, and the translate loop for all controllers.
class DeviceManager {
public:
    DeviceManager();
    ~DeviceManager();

    DeviceManager(const DeviceManager&) = delete;
    DeviceManager& operator=(const DeviceManager&) = delete;

    /// Scan /dev/input/ for matching Sony controllers and open them.
    void scan();

    /// Handle a udev hotplug add event for an evdev path.
    void on_device_added(const std::string& evdev_path);

    /// Handle a udev hotplug remove event.
    void on_device_removed(const std::string& evdev_path);

    /// Run one iteration of the translate loop for all slots.
    /// Best called from an epoll wait.
    void translate_events();

    /// Set profile on a slot (by evdev path).
    void set_profile(const std::string& evdev_path, const Profile& p);

    /// Gadget-bridge mode (E3): route input to the bridge instead of virtual
    /// devices, and accept output (rumble/lightbar) from the bridge socket.
    void enable_bridge(BridgeServer* bridge) noexcept { bridge_ = bridge; }

    /// Enable the conservative input gate on all (and future) slots.
    void set_conservative_gate(bool on);

    /// Apply a DS4 output report (id 0x05) received from the gadget shim.
    /// Called from the bridge thread — guards against main-thread slot churn.
    void apply_bridge_output(const std::uint8_t* data, std::size_t len);

    /// Send PAD_INFO frames for all open slots (bridge connected / pad added).
    void bridge_announce_slots();

    /// Access all active slots (for status queries).
    [[nodiscard]] const auto& slots() const noexcept { return slots_; }

private:
    void open_slot(const std::string& evdev_path);
    void close_slot(const std::string& evdev_path);

    BridgeServer* bridge_ = nullptr;
    bool conservative_ = false;
    std::mutex    bridge_out_mtx_; // bridge output cb vs close_slot/scan races
    std::unordered_map<std::string, ControllerSlot> slots_;
};

} // namespace ds4linux::daemon
