/**
 * Generated from docs/openapi.yaml (ProxyConfig).
 * Which proxy core owns the per-node TUN interfaces.
 */
export interface ProxyConfig {
  /**
   * sing-box (default) or xray. Xray older than 26.10.17 cannot be selected.
   */
  core?: string;
  /**
   * Path to the xray binary. Empty searches /opt/bin/xray, /opt/usr/bin/xray, then PATH.
   */
  xray_bin?: string;
  /**
   * Seconds Xray waits for a proxy handshake (policy.levels.0.handshake). Default 8.
   */
  xray_handshake_s?: number;
  /**
   * Seconds an idle connection is kept (policy.levels.0.connIdle). Default 120; Xray's own default is 300.
   */
  xray_conn_idle_s?: number;
  /**
   * Seconds to keep a connection after the server closed its side (policy.levels.0.uplinkOnly). Default 2.
   */
  xray_uplink_only_s?: number;
  /**
   * Seconds to keep a connection after the client closed its side (policy.levels.0.downlinkOnly). Default 2.
   */
  xray_downlink_only_s?: number;
  /**
   * Restart Xray under its resource limits (below) or when every member of a test group is down. Default true. Never switches to sing-box.
   */
  xray_watchdog?: boolean;
  /**
   * Restart Xray when its memory, resident plus swapped out, exceeds this many MiB. Default 100.
   */
  xray_max_rss_mb?: number;
  /**
   * Restart Xray when it holds more open file descriptors than this. Default 1500.
   */
  xray_max_fds?: number;
  /**
   * Seconds between watchdog checks. Default 15. The watchdog has its own thread and only reads /proc.
   */
  xray_watchdog_interval_s?: number;
  /**
   * Minimum seconds between watchdog restarts. Doubles after each restart in a row, up to one hour. Default 120.
   */
  xray_restart_backoff_s?: number;
  /**
   * Consecutive failed probes before a test-group member is declared down. Default 2 when core is xray and 1 (the previous behaviour) with sing-box.
   */
  failover_failures?: number;
}
