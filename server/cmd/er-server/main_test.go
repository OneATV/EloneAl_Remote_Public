package main

import "testing"

func TestValidateTLSListenAddress(t *testing.T) {
	for _, addr := range []string{"127.0.0.1:43871", "10.20.30.3:43871", "[::1]:43871"} {
		if err := validateListenAddr(addr); err != nil {
			t.Errorf("valid address %q rejected: %v", addr, err)
		}
	}
	for _, addr := range []string{"", ":43871", "0.0.0.0:43871", "[::]:43871", "remote.example.org:43871", "127.0.0.1", "127.0.0.1:"} {
		if err := validateListenAddr(addr); err == nil {
			t.Errorf("invalid address %q accepted", addr)
		}
	}
}

func TestValidateRouterPerimeterConfig(t *testing.T) {
	if err := validateRouterPerimeterConfig("10.20.30.3:43871", "1", "1"); err != nil {
		t.Fatalf("valid configuration rejected: %v", err)
	}
	for _, tc := range []struct{ tls, link, consent string }{
		{"", "1", "1"},
		{"10.20.30.3:43871", "", "1"},
		{"10.20.30.3:43871", "1", ""},
		{"10.20.30.3:43871", "0", "1"},
		{"10.20.30.3:43871", "1", "0"},
	} {
		if err := validateRouterPerimeterConfig(tc.tls, tc.link, tc.consent); err == nil {
			t.Fatalf("incomplete config accepted: %+v", tc)
		}
	}
}
