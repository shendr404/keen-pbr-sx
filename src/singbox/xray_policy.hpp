#pragma once

namespace keen_pbr3 {

// Xray policy level 0 (the level every connection uses here). Xray's own
// defaults keep an idle connection for 300 s, so a client reconnect storm
// leaves thousands of dead connections (and their buffers and fds) behind.
// The defaults here free them within two minutes.
struct XrayPolicy {
    int handshake_s{8};
    int conn_idle_s{120};
    int uplink_only_s{2};
    int downlink_only_s{2};
};

}  // namespace keen_pbr3
