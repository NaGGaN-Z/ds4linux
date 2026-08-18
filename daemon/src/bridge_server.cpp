// ds4linux::daemon — Bridge server implementation

#include "ds4linux/bridge_server.h"
#include "ds4linux/bridge_protocol.h"

#include <cerrno>
#include <cstring>
#include <iostream>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

namespace ds4linux::daemon {

using bridge::FrameType;

BridgeServer::~BridgeServer() {
    stop();
}

bool BridgeServer::start(const std::string& socket_path, OutputCb on_output,
                         ClientCb on_client) {
    on_output_ = std::move(on_output);
    on_client_ = std::move(on_client);

    listen_fd_ = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (listen_fd_ < 0) {
        std::cerr << "[bridge] socket(): " << std::strerror(errno) << "\n";
        return false;
    }

    ::unlink(socket_path.c_str()); // stale socket from a previous run

    sockaddr_un addr{};
    addr.sun_family = AF_UNIX;
    std::strncpy(addr.sun_path, socket_path.c_str(), sizeof(addr.sun_path) - 1);
    if (::bind(listen_fd_, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) < 0) {
        std::cerr << "[bridge] bind(" << socket_path << "): "
                  << std::strerror(errno) << "\n";
        ::close(listen_fd_);
        listen_fd_ = -1;
        return false;
    }
    ::chmod(socket_path.c_str(), 0600); // root-only: daemon and shim both run elevated

    if (::listen(listen_fd_, 1) < 0) {
        std::cerr << "[bridge] listen(): " << std::strerror(errno) << "\n";
        ::close(listen_fd_);
        ::unlink(socket_path.c_str());
        listen_fd_ = -1;
        return false;
    }

    socket_path_ = socket_path;
    running_ = true;
    thread_ = std::thread(&BridgeServer::run, this);
    std::cout << "[bridge] listening on " << socket_path << "\n";
    return true;
}

void BridgeServer::stop() {
    if (!running_.exchange(false)) return;

    if (client_fd_.exchange(-1) >= 0) {
        // shutdown() wakes the recv() parked in run()
        ::shutdown(client_fd_, SHUT_RDWR);
    }
    if (listen_fd_ >= 0) {
        ::shutdown(listen_fd_, SHUT_RDWR);
        ::close(listen_fd_);
        listen_fd_ = -1;
    }
    if (thread_.joinable()) thread_.join();
    if (!socket_path_.empty()) {
        ::unlink(socket_path_.c_str());
        socket_path_.clear();
    }
    std::cout << "[bridge] stopped\n";
}

void BridgeServer::run() {
    std::vector<std::uint8_t> buf;

    while (running_) {
        int fd = ::accept4(listen_fd_, nullptr, nullptr, SOCK_CLOEXEC);
        if (fd < 0) {
            if (errno == EINTR) continue;
            if (!running_) break;
            std::cerr << "[bridge] accept(): " << std::strerror(errno) << "\n";
            break;
        }

        // Exactly one client: refuse extra connections
        int cur = client_fd_.load();
        if (cur >= 0 || !client_fd_.compare_exchange_strong(cur, fd)) {
            std::cerr << "[bridge] refusing second client\n";
            ::close(fd);
            continue;
        }

        std::cout << "[bridge] shim connected (fd=" << fd << ")\n";
        if (on_client_) on_client_(); // daemon sends PAD_INFO for all slots

        buf.clear();
        while (running_) {
            std::uint8_t chunk[4096];
            ssize_t n = ::recv(fd, chunk, sizeof(chunk), 0);
            if (n < 0) {
                if (errno == EINTR) continue;
                break;
            }
            if (n == 0) break; // peer gone

            buf.insert(buf.end(), chunk, chunk + n);
            FrameType type;
            std::vector<std::uint8_t> payload;
            while (bridge::decode_frame(buf, type, payload)) {
                if (type == FrameType::Output && on_output_) {
                    on_output_(payload.data(), payload.size());
                } else if (type == FrameType::GetCalib) {
                    // Bonus (spec 0x05/0x06) — not in MVP; the shim
                    // synthesizes 0x02 itself.
                }
            }
        }

        std::cout << "[bridge] shim disconnected\n";
        int stale = fd;
        client_fd_.compare_exchange_strong(stale, -1); // clear only if still ours
        ::close(fd);
        // Loop back to accept a reconnecting shim (spec: retry with backoff).
    }
}

static bool send_frame_locked(int fd, const std::vector<std::uint8_t>& frame) {
    size_t off = 0;
    while (off < frame.size()) {
        ssize_t w = ::send(fd, frame.data() + off, frame.size() - off, MSG_NOSIGNAL);
        if (w > 0) {
            off += static_cast<size_t>(w);
            continue;
        }
        if (w < 0 && errno == EINTR) continue;
        return false; // EAGAIN (drop — fresher report follows) or hard error
    }
    return true;
}

void BridgeServer::send_input(const std::uint8_t report[64]) {
    int fd = client_fd_.load();
    if (fd < 0) return;
    auto frame = bridge::encode_frame(FrameType::Input, report, 64);
    std::lock_guard<std::mutex> lk(send_mtx_);
    send_frame_locked(fd, frame);
}

void BridgeServer::send_pad_info(bool usb_transport, const std::uint8_t mac[6]) {
    int fd = client_fd_.load();
    if (fd < 0) return;
    std::uint8_t data[7];
    data[0] = usb_transport ? 0 : 1;
    std::memcpy(data + 1, mac, 6);
    auto frame = bridge::encode_frame(FrameType::PadInfo, data, sizeof(data));
    std::lock_guard<std::mutex> lk(send_mtx_);
    send_frame_locked(fd, frame);
}

void BridgeServer::send_pad_gone() {
    int fd = client_fd_.load();
    if (fd < 0) return;
    auto frame = bridge::encode_frame(FrameType::PadGone, nullptr, 0);
    std::lock_guard<std::mutex> lk(send_mtx_);
    send_frame_locked(fd, frame);
}

} // namespace ds4linux::daemon
