package polnug

import (
	"testing"
	"time"
)

func TestCIDRMatching(t *testing.T) {
	r := NewRouter(nil, []string{".ru", "10.20.0.0/16"}, []string{"149.154.160.0/20", "91.108.4.0/22", "t.me"}, true)
	direct, reason := r.Decide("149.154.167.151:443")
	if direct || reason != "POLNUG_VPN" {
		t.Fatalf("expected Telegram IP via POLNUG_VPN, got direct=%v reason=%s", direct, reason)
	}
	direct, reason = r.Decide("91.108.5.10:5222")
	if direct || reason != "POLNUG_VPN" {
		t.Fatalf("expected Telegram DC IP via POLNUG_VPN, got direct=%v reason=%s", direct, reason)
	}
	direct, reason = r.Decide("api.t.me:443")
	if direct || reason != "POLNUG_VPN" {
		t.Fatalf("expected t.me via POLNUG_VPN, got direct=%v reason=%s", direct, reason)
	}
}

func TestTimeoutTTLLadder(t *testing.T) {
	if timeoutTTLForStreak(1) != 3*time.Minute {
		t.Fatalf("expected 3m for streak 1")
	}
	if timeoutTTLForStreak(2) != 30*time.Minute {
		t.Fatalf("expected 30m for streak 2")
	}
	if timeoutTTLForStreak(3) != 4*time.Hour {
		t.Fatalf("expected 4h for streak 3")
	}
}
