package common

import "testing"

func TestNodeKeyFromProxy(t *testing.T) {
	p1 := Proxy{"server": "us1.example.com", "port": 443}
	if got := NodeKeyFromProxy(p1); got != "us1.example.com:443" {
		t.Fatalf("got %q, want %q", got, "us1.example.com:443")
	}

	p2 := Proxy{
		"server": "cdn.example.com",
		"port":   443,
		"ws-opts": map[string]any{
			"headers": map[string]any{
				"Host": "node1.example.org",
			},
		},
	}
	want := "cdn.example.com:443|node1.example.org"
	if got := NodeKeyFromProxy(p2); got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}
