package polnug

import "testing"

func TestRouterDirectAndVPNRules(t *testing.T) {
	direct := []string{".ru", "max.ru", "vk.com", "ozon.ru"}
	vpn := []string{"blocked.ru", "discord.com"}
	r := NewRouter(nil, direct, vpn, false)

	cases := []struct {
		target     string
		wantDirect bool
		wantReason string
	}{
		{"127.0.0.1:443", true, "LOCAL"},
		{"192.168.1.10:80", true, "LOCAL"},
		{"gosuslugi.ru:443", true, "POLNUG_DIRECT"},
		{"web.max.ru:443", true, "POLNUG_DIRECT"},
		{"api.vk.com:443", true, "POLNUG_DIRECT"},
		{"blocked.ru:443", false, "POLNUG_VPN"},
		{"discord.com:443", false, "POLNUG_VPN"},
		{"example.org:443", false, "DEFAULT_MASS"},
	}

	for _, tc := range cases {
		gotDirect, gotReason := r.Decide(tc.target)
		if gotDirect != tc.wantDirect || gotReason != tc.wantReason {
			t.Fatalf("Decide(%q) = (%v, %q), want (%v, %q)", tc.target, gotDirect, gotReason, tc.wantDirect, tc.wantReason)
		}
	}
}

func TestRouterUDPAndForceDirectHelper(t *testing.T) {
	r := NewRouter(nil, []string{".ru", "max.ru"}, []string{"discord.gg"}, true)

	if !r.IsForceDirect("MAX.RU.") {
		t.Fatal("expected MAX.RU. to match ForceDirect")
	}
	if r.IsForceDirect("example.com") {
		t.Fatal("example.com must not match ForceDirect")
	}

	if d, reason := r.DecideUDP("1.1.1.1:3544"); !d || reason != "TEREDO_DIRECT" {
		t.Fatalf("expected TEREDO_DIRECT, got (%v, %q)", d, reason)
	}
	if d, reason := r.DecideUDP("ozon.ru:443"); !d || reason != "POLNUG_UDP_DIR" {
		t.Fatalf("expected POLNUG_UDP_DIR, got (%v, %q)", d, reason)
	}
	if d, reason := r.DecideUDP("discord.gg:50000"); d || reason != "POLNUG_UDP_VPN" {
		t.Fatalf("expected POLNUG_UDP_VPN, got (%v, %q)", d, reason)
	}
}
