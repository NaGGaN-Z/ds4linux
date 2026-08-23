// ds4linux daemon — main entry point
//
// Headless daemon: grabs DualSense/DS4 controllers, creates virtual DS4
// devices, and forwards input + rumble. Hides the real controller from
// other applications (including Steam).
//
// Modes:
//   default                  — virtual DS4 via /dev/uhid (+ uinput touch/motion)
//   --gadget-bridge          — E3: no virtual devices; input streams to the
//                              gadget-shim over /run/ds4linux-bridge.sock,
//                              rumble/lightbar arrive from it
//   --bridge-socket <path>   — override the bridge socket path
//
// Runs as: systemd service (root) → /usr/bin/ds4linux-daemon

#include "ds4linux/constants.h"
#include "ds4linux/device_manager.h"
#include "ds4linux/bridge_server.h"

#include <csignal>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <sys/epoll.h>
#include <unistd.h>
#include <unordered_map>

using namespace ds4linux;
using namespace ds4linux::daemon;

// ── Globals (signal safe) ────────────────────────────────────────────────────
static volatile sig_atomic_t g_running = 1;

static void signal_handler(int /*sig*/) {
    g_running = 0;
}

// ── Epoll helpers ────────────────────────────────────────────────────────────

static void epoll_add(int epfd, int fd, uint32_t events = EPOLLIN) {
    struct epoll_event ev{};
    ev.events  = events;
    ev.data.fd = fd;
    if (::epoll_ctl(epfd, EPOLL_CTL_ADD, fd, &ev) < 0) {
        perror("epoll_ctl ADD");
    }
}

// ── main ─────────────────────────────────────────────────────────────────────

int main(int argc, char** argv) {
    bool gadget_bridge = false;
    bool conservative = false;
    std::string bridge_socket = std::string(kBridgeSocketPath);

    for (int i = 1; i < argc; ++i) {
        if (std::strcmp(argv[i], "--gadget-bridge") == 0) {
            gadget_bridge = true;
        } else if (std::strcmp(argv[i], "--conservative") == 0) {
            conservative = true;
        } else if (std::strcmp(argv[i], "--bridge-socket") == 0 && i + 1 < argc) {
            bridge_socket = argv[++i];
        } else {
            std::cerr << "usage: ds4linux-daemon [--gadget-bridge] "
                         "[--bridge-socket <path>]\n";
            return EXIT_FAILURE;
        }
    }

    std::cout << "[ds4linux] Daemon v" << kVersion << " starting"
              << (gadget_bridge ? " (gadget-bridge mode)" : "") << "\n";

    // ── Signal handling ──────────────────────────────────────────────────────
    struct sigaction sa{};
    sa.sa_handler = signal_handler;
    sigemptyset(&sa.sa_mask);
    ::sigaction(SIGINT,  &sa, nullptr);
    ::sigaction(SIGTERM, &sa, nullptr);

    // ── Device manager ───────────────────────────────────────────────────────
    DeviceManager devmgr;
    if (conservative) {
        devmgr.set_conservative_gate(true);
        std::cout << "[ds4linux] conservative gate ON "
                     "(input: deadband+125Hz tick; at rest the stream stops)\n";
    }

    // ── Gadget bridge (E3 Phase 2) ───────────────────────────────────────────
    static BridgeServer bridge; // static: outlives the loop, stopped at exit
    if (gadget_bridge) {
        devmgr.enable_bridge(&bridge);
        if (!bridge.start(bridge_socket,
                          /*on_output=*/[&devmgr](const std::uint8_t* d, std::size_t n) {
                              devmgr.apply_bridge_output(d, n);
                          },
                          /*on_client=*/[&devmgr]() {
                              devmgr.bridge_announce_slots();
                          })) {
            return EXIT_FAILURE;
        }
    }

    devmgr.scan();

    // ── epoll setup ──────────────────────────────────────────────────────────
    int epfd = ::epoll_create1(EPOLL_CLOEXEC);
    if (epfd < 0) {
        perror("epoll_create1");
        return EXIT_FAILURE;
    }

    // Register all physical + virtual device fds
    std::unordered_map<int, std::string> registered_fds;

    auto sync_epoll = [&]() {
        for (auto& [path, slot] : devmgr.slots()) {
            auto reg = [&](int fd, const char* label) {
                if (fd >= 0 && !registered_fds.count(fd)) {
                    epoll_add(epfd, fd);
                    registered_fds[fd] = path;
                    std::cout << "[ds4linux] epoll: " << label
                              << " fd=" << fd << " (" << path << ")\n";
                }
            };
            if (slot.physical)          reg(slot.physical->fd(),          "gamepad");
            if (slot.physical_touchpad) reg(slot.physical_touchpad->fd(), "touchpad");
            if (slot.physical_motion)   reg(slot.physical_motion->fd(),   "motion");
            // UHID fd for output events (rumble/LED from applications)
            if (slot.virtual_dev)       reg(slot.virtual_dev->fd(),       "uhid-gamepad");
        }
    };

    sync_epoll();

    if (devmgr.slots().empty()) {
        std::cerr << "[ds4linux] No controllers found. "
                     "Make sure the daemon is running as root.\n";
    }

    // ── Main loop ────────────────────────────────────────────────────────────
    struct epoll_event events[kEpollMaxEvents];
    std::cout << "[ds4linux] Entering main loop (Ctrl+C to stop)\n";

    while (g_running) {
        int nfds = ::epoll_wait(epfd, events, kEpollMaxEvents, 200 /*ms*/);

        if (nfds > 0) {
            devmgr.translate_events();
        }
        sync_epoll(); // pick up fds of newly opened slots (hotplug)
    }

    std::cout << "[ds4linux] Daemon shutting down\n";
    if (gadget_bridge) bridge.stop();
    ::close(epfd);
    return EXIT_SUCCESS;
}
