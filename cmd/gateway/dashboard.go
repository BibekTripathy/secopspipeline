package main

import (
	"log/slog"
	"net"
	"net/http"
	"strings"

	"github.com/BibekTripathy/SecOpsPipeline/internal/config"
	"github.com/BibekTripathy/SecOpsPipeline/internal/dashboard"
	"github.com/BibekTripathy/SecOpsPipeline/internal/metrics"
	"github.com/BibekTripathy/SecOpsPipeline/internal/store"
	"github.com/BibekTripathy/SecOpsPipeline/internal/transport/githttp"
)

// isLoopbackListen reports whether a listen address binds only to the local
// machine: 127.0.0.0/8, ::1 or "localhost". An empty host (":9090") or an
// unspecified one (0.0.0.0, ::) listens on every interface and is not
// loopback. Anything unparseable is treated as non-loopback, the safe answer.
func isLoopbackListen(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		host = addr
	}
	host = strings.TrimSuffix(strings.TrimPrefix(host, "["), "]")
	if i := strings.IndexByte(host, '%'); i >= 0 { // IPv6 zone, e.g. ::1%lo
		host = host[:i]
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// shouldMountDashboard decides whether the dashboard goes on the admin
// listener. It accepts personal access tokens, so by default it is only
// reachable from the machine it runs on; exposing it on a network interface
// needs dashboard.allow_remote. When the dashboard is enabled but refused,
// warning says why and how to change that; it is empty otherwise.
func shouldMountDashboard(adminListen string, cfg config.DashboardConfig) (mount bool, warning string) {
	if !cfg.Enabled || adminListen == "" {
		return false, ""
	}
	if cfg.AllowRemote || isLoopbackListen(adminListen) {
		return true, ""
	}
	return false, "dashboard is enabled but not mounted: admin_listen " + adminListen +
		" is not a loopback address. Bind admin_listen to 127.0.0.1 (and reach it through an " +
		"SSH tunnel or a TLS reverse proxy), or set dashboard.allow_remote: true to serve it " +
		"on this address; behind a TLS proxy also set dashboard.origin"
}

// mountDashboard attaches the dashboard to the admin mux when the rules above
// allow it, and says what it did in the log.
//
// data carries what the JSON endpoints need (the serve process's reviewer,
// audit log path and hold expiry); reg receives the dashboard's login failure
// counters and may be nil. A zero data serves login and the SPA only.
func mountDashboard(mux *http.ServeMux, adminListen string, cfg config.DashboardConfig,
	db *store.DB, data dashboard.Data, reg *metrics.Registry, log *slog.Logger) error {

	mount, warning := shouldMountDashboard(adminListen, cfg)
	if warning != "" {
		log.Warn(warning)
	}
	if !mount {
		return nil
	}
	srv, err := dashboard.New(dashboard.Options{Auth: db, Log: log, Config: cfg, Data: data, Metrics: reg})
	if err != nil {
		return err
	}
	githttp.MountDashboard(mux, srv.Handler())
	log.Info("reviewer dashboard enabled", "url_path", "/dashboard/", "allow_remote", cfg.AllowRemote)
	return nil
}
