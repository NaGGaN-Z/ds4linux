#pragma once
// ds4linux::daemon — Bridge server (daemon side of the gadget bridge)
//
// Owns /run/ds4linux-bridge.sock (default), accepts exactly one client
// (the gadget-shim), and moves binary frames both ways:
//   INPUT   — send_input() from the translate loop (latest-state, drops on EAGAIN)
//   OUTPUT  — on_output callback (raw DS4 0x05 report) into DeviceManager
//   PAD_INFO/PAD_GONE — sent by DeviceManager on slot lifecycle events

#include <atomic>
#include <cstdint>
#include <functional>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

namespace ds4linux::daemon {

class BridgeServer {
public:
    using OutputCb = std::function<void(const std::uint8_t*, std::size_t)>;
    using ClientCb = std::function<void()>;

    BridgeServer() = default;
    ~BridgeServer();

    BridgeServer(const BridgeServer&) = delete;
    BridgeServer& operator=(const BridgeServer&) = delete;

    // Bind + listen + spawn the accept/recv thread. Returns false on error
    // (socket path stays owned by us only on success).
    bool start(const std::string& socket_path, OutputCb on_output, ClientCb on_client);

    void stop();

    [[nodiscard]] bool client_connected() const noexcept { return client_fd_.load() >= 0; }

    // ── D→S sends (no-op without a connected client) ───────────────────────
    void send_input(const std::uint8_t report[64]);
    void send_pad_info(bool usb_transport, const std::uint8_t mac[6]);
    void send_pad_gone();

private:
    void run(); // accept + recv loop

    int listen_fd_ = -1;
    std::atomic<int> client_fd_{-1};
    std::string socket_path_;

    std::thread thread_;
    std::atomic<bool> running_{false};
    std::mutex send_mtx_; // serializes writes on the client socket

    OutputCb on_output_;
    ClientCb on_client_;
};

} // namespace ds4linux::daemon
