package main

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
)

func TestParsers(t *testing.T) {
	cases := []struct{ name, uri, proto string }{
		{"vless", "vless://11111111-1111-4111-8111-111111111111@example.com:443?encryption=none&security=tls&sni=example.com&type=ws&path=%2Fws#test", "vless"},
		{"trojan", "trojan://secret@example.com:443?security=tls&sni=example.com#test", "trojan"},
		{"ss", "ss://YWVzLTI1Ni1nY206cGFzcw==@example.com:8388#test", "shadowsocks"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			o, _, e := parseURI(tc.uri)
			if e != nil {
				t.Fatal(e)
			}
			if o.Protocol != tc.proto {
				t.Fatalf("got %s", o.Protocol)
			}
		})
	}
	vm := map[string]interface{}{"add": "example.com", "port": 443, "id": "11111111-1111-4111-8111-111111111111", "aid": 0, "net": "ws", "tls": "tls", "host": "cdn.example.com", "path": "/ws", "ps": "vmess test"}
	b, _ := json.Marshal(vm)
	uri := "vmess://" + base64.RawStdEncoding.EncodeToString(b)
	o, _, e := parseURI(uri)
	if e != nil {
		t.Fatal(e)
	}
	if o.Protocol != "vmess" {
		t.Fatal(o.Protocol)
	}
}
func TestRejectInvalid(t *testing.T) {
	for _, u := range []string{"", "http://example.com", "vless://bad", "ss://bad"} {
		if _, _, e := parseURI(u); e == nil {
			t.Fatalf("expected reject: %q", u)
		}
	}
}

func TestVLESSSecurityParsing(t *testing.T) {
	uri := "vless://11111111-1111-4111-8111-111111111111@example.com:443?security=reality&type=tcp&sni=example.com&pbk=publickey&sid=abcd"
	o, _, err := parseURI(uri)
	if err != nil {
		t.Fatal(err)
	}
	if o.StreamSettings == nil || o.StreamSettings.Security != "reality" || o.StreamSettings.RealitySettings["publicKey"] != "publickey" {
		t.Fatalf("Reality not parsed: %#v", o.StreamSettings)
	}
}
func TestFriendlySecurityErrors(t *testing.T) {
	got := friendlyXrayConfigError([]byte("vless without TLS or other encryption is prohibited"))
	if !strings.Contains(got, "TLS یا REALITY") {
		t.Fatal(got)
	}
}
