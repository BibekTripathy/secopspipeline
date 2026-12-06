package main

import (
	"bytes"
	"context"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/BibekTripathy/SecOpsPipeline/internal/config"
	"github.com/BibekTripathy/SecOpsPipeline/internal/dashboard"
	"github.com/BibekTripathy/SecOpsPipeline/internal/store"
	"github.com/BibekTripathy/SecOpsPipeline/internal/transport/githttp"
)

func TestIsLoopbackListen(t *testing.T) {
	tests := []struct {
		addr string
		want bool
	}{
		{"127.0.0.1:9090", true},
		{"127.1.2.3:9090", true},
		{"[::1]:9090", true},
		{"localhost:9090", true},
		{"LOCALHOST:9090", true},
		{"[::ffff:127.0.0.1]:9090", true},
		{"[::1%lo]:9090", true},
		{":9090", false},
		{"0.0.0.0:9090", false},
		{"[::]:9090", false},
		{"10.0.0.5:9090", false},
		{"192.168.1.10:9090", false},
		{"gateway.internal:9090", false},
		{"128.0.0.1:9090", false},
		{"localhost.evil.example:9090", false},
		{"", false},
		{"garbage", false},
	}
	for _, tt := range tests {
		if got := config.IsLoopbackListen(tt.addr); got != tt.want {
			t.Errorf("config.IsLoopbackListen(%q) = %v, want %v", tt.addr, got, tt.want)
		}
	}
}

func TestShouldMountDashboard(t *testing.T) {
	on := config.DashboardConfig{Enabled: true}
	tests := []struct {
		name     string
		addr     string
		cfg      config.DashboardConfig
		mount    bool
		wantWarn bool
	}{
		{"loopback", "127.0.0.1:9090", on, true, false},
		{"all interfaces refused", ":9090", on, false, true},
		{"0.0.0.0 refused", "0.0.0.0:9090", on, false, true},
		{"remote allowed", "0.0.0.0:9090", config.DashboardConfig{Enabled: true, AllowRemote: true}, true, false},
		{"disabled on loopback", "127.0.0.1:9090", config.DashboardConfig{}, false, false},
		{"disabled with allow_remote", "0.0.0.0:9090", config.DashboardConfig{AllowRemote: true}, false, false},
		{"admin listener off", "", on, false, false},
	}
	for _, tt := range tests {
		mount, warn := shouldMountDashboard(tt.addr, tt.cfg)
		if mount != tt.mount || (warn != "") != tt.wantWarn {
			t.Errorf("%s: mount=%v warn=%q, want mount=%v warn=%v", tt.name, mount, warn, tt.mount, tt.wantWarn)
		}
		if tt.wantWarn && !strings.Contains(warn, "allow_remote") {
			t.Errorf("%s: warning does not say how to enable: %q", tt.name, warn)
		}
	}
}

func TestDashboardMountsOnAdminOnly(t *testing.T) {
	db, err := store.Open(context.Background(), filepath.Join(t.TempDir(), "gateway.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	cfg := config.Default().Dashboard
	cfg.SessionTTL = time.Hour
	var logs bytes.Buffer
	log := slog.New(slog.NewTextHandler(&logs, nil))

	// Loopback: mounted on the admin mux, existing endpoints untouched.
	admin := githttp.AdminMux(nil, nil, "test")
	if err := mountDashboard(admin, "127.0.0.1:9090", cfg, db, dashboard.Data{}, nil, log); err != nil {
		t.Fatal(err)
	}
	for path, want := range map[string]int{
		"/dashboard/": http.StatusOK, "/api/session": http.StatusUnauthorized, "/healthz": http.StatusOK,
	} {
		rr := httptest.NewRecorder()
		admin.ServeHTTP(rr, httptest.NewRequest("GET", path, nil))
		if rr.Code != want {
			t.Errorf("admin %s = %d, want %d", path, rr.Code, want)
		}
	}

	// Non-loopback without allow_remote: not mounted, and the log says why.
	locked := githttp.AdminMux(nil, nil, "test")
	if err := mountDashboard(locked, "0.0.0.0:9090", cfg, db, dashboard.Data{}, nil, log); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"/dashboard/", "/api/session"} {
		rr := httptest.NewRecorder()
		locked.ServeHTTP(rr, httptest.NewRequest("GET", path, nil))
		if rr.Code != http.StatusNotFound {
			t.Errorf("unmounted admin %s = %d, want 404", path, rr.Code)
		}
	}
	if !strings.Contains(logs.String(), "allow_remote") {
		t.Errorf("no warning logged: %s", logs.String())
	}

	// The git listener never serves the dashboard, mounted or not.
	git := &githttp.Server{}
	for _, path := range []string{"/dashboard/", "/dashboard/assets/x.js", "/api/session"} {
		for _, method := range []string{"GET", "POST"} {
			rr := httptest.NewRecorder()
			git.ServeHTTP(rr, httptest.NewRequest(method, path, nil))
			if rr.Code != http.StatusNotFound {
				t.Errorf("git listener %s %s = %d, want 404", method, path, rr.Code)
			}
		}
	}
}
