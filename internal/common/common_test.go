package common

import (
	"regexp"
	"testing"
)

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

func TestInferRegionFromName(t *testing.T) {
	cases := []struct {
		name string
		want string
	}{
		{"[AI专用]🇨🇳TW01 / 0.5x / Hinet🏠", "TW"},
		{"[AI专用]🇺🇸US11 / 2.0x / AT&T🏠🌟", "US"},
		{"[AI专用] 台湾原生01 5倍率", "TW"},
		{"[AI专用] 日本aws-1", "JP"},
		{"[AI专用]🇬🇧UK01🌟", "GB"},
		{"[AI专用] 新加坡移动优化 01", "SG"},
		{"[AI专用] 美国 凤凰城 01", "US"},
		{"[AI专用] 中国专线 01", "CN"},
		{"[AI专用] Plus Node Dedicated Domain", ""},
	}
	for _, tc := range cases {
		if got := InferRegionFromName(tc.name); got != tc.want {
			t.Errorf("InferRegionFromName(%q) = %q, want %q", tc.name, got, tc.want)
		}
	}
}

func TestClassifyIPType(t *testing.T) {
	resRe := regexp.MustCompile(`(?i)(🏠|住宅|家宽|ISP|Residential|Hinet|SeedNet|HKT|AT&T|Comcast|Verizon|Charter|Starlink|星链)`)
	natRe := regexp.MustCompile(`(?i)(原生|Native)`)

	cases := []struct {
		name string
		want string
	}{
		{"[AI专用]🇨🇳TW01 / 0.5x / Hinet🏠", "residential"},
		{"[AI专用]🇺🇸US11 / 2.0x / AT&T🏠🌟", "residential"},
		{"[AI专用] 台湾原生01 5倍率", "native"},
		{"[AI专用] 日本aws-1", "datacenter"},
	}
	for _, tc := range cases {
		if got := ClassifyIPType(tc.name, resRe, natRe); got != tc.want {
			t.Errorf("ClassifyIPType(%q) = %q, want %q", tc.name, got, tc.want)
		}
	}
}
