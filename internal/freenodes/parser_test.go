package freenodes

import (
	"context"
	"encoding/base64"
	"strings"
	"testing"
)

func TestParseURIsAndRoutingFilter(t *testing.T) {
	vless := "vless://11111111-1111-1111-1111-111111111111@1.1.1.1:443?security=reality&sni=example.com&fp=chrome&pbk=PUBKEY&sid=01ab&type=ws&path=%2Fws#HK-01"
	n := ParseURI(vless)
	if n == nil || n["type"] != "vless" || n["tls"] != true || n["servername"] != "example.com" {
		t.Fatalf("unexpected vless parse: %#v", n)
	}
	if _, ok := n["reality-opts"]; !ok {
		t.Fatalf("expected reality-opts in vless node: %#v", n)
	}

	trojan := "trojan://secret@8.8.8.8:443?sni=cdn.example.com&type=grpc&serviceName=svc#JP-01"
	tn := ParseURI(trojan)
	if tn == nil || tn["type"] != "trojan" || tn["password"] != "secret" || tn["tls"] != true {
		t.Fatalf("unexpected trojan parse: %#v", tn)
	}

	ssUser := base64.StdEncoding.EncodeToString([]byte("aes-256-gcm:pass123"))
	ss := "ss://" + ssUser + "@9.9.9.9:8388#US-01"
	sn := ParseURI(ss)
	if sn == nil || sn["type"] != "ss" || sn["cipher"] != "aes-256-gcm" || sn["password"] != "pass123" {
		t.Fatalf("unexpected ss parse: %#v", sn)
	}

	vmessJSON := `{"add":"4.2.2.1","port":"443","id":"22222222-2222-2222-2222-222222222222","aid":"0","net":"ws","tls":"tls","host":"ws.example.com","path":"/v","ps":"SG-01"}`
	vm := ParseURI("vmess://" + base64.StdEncoding.EncodeToString([]byte(vmessJSON)))
	if vm == nil || vm["type"] != "vmess" || vm["server"] != "4.2.2.1" || vm["tls"] != true {
		t.Fatalf("unexpected vmess parse: %#v", vm)
	}

	hy2 := ParseURI("hy2://pw123@1.0.0.1:443?sni=hy.example.com&insecure=1#DE-01")
	if hy2 == nil || hy2["type"] != "hysteria2" || hy2["sni"] != "hy.example.com" {
		t.Fatalf("unexpected hy2 parse: %#v", hy2)
	}

	anytls := ParseURI("anytls://pw456@208.67.222.222:443?sni=any.example.com&udp=1#FR-01")
	if anytls == nil || anytls["type"] != "anytls" || anytls["udp"] != true {
		t.Fatalf("unexpected anytls parse: %#v", anytls)
	}

	if IsRoutableServer("127.0.0.1") || IsRoutableServer("10.0.0.1") || IsRoutableServer("localhost") {
		t.Fatalf("expected private/local addresses to be rejected")
	}
	if !IsRoutableServer("1.1.1.1") || !IsRoutableServer("node.example.com") {
		t.Fatalf("expected public IP and domain to be accepted")
	}

	yml, err := ToClashYAML([]Node{n, tn})
	if err != nil || !strings.Contains(yml, "proxies:") || strings.Contains(yml, "region:") {
		t.Fatalf("unexpected clash yaml: err=%v yaml=%s", err, yml)
	}
}

func TestFetchManualAndAutoRegionBalancing(t *testing.T) {
	sample := strings.Join([]string{
		"trojan://p1@1.1.1.1:443#HK-Node-1",
		"trojan://p2@1.1.1.2:443#HK-Node-2",
		"trojan://p3@8.8.8.8:443#US-Node-1",
		"trojan://p4@127.0.0.1:443#Local-Invalid",
	}, "\n")

	resAuto, err := Fetch(context.Background(), FetchOptions{
		MaxNodes:   2,
		RegionMode: "auto",
		FetchFunc:  func(context.Context, string) (string, error) { return sample, nil },
	})
	if err != nil {
		t.Fatalf("auto fetch failed: %v", err)
	}
	if len(resAuto.Nodes) != 2 {
		t.Fatalf("expected 2 nodes, got %d", len(resAuto.Nodes))
	}
	// Auto mode should round-robin hong-kong and north-america instead of picking two HK nodes.
	if resAuto.RegionSummary["hong-kong"] != 1 || resAuto.RegionSummary["north-america"] != 1 {
		t.Fatalf("expected balanced regions, got %#v", resAuto.RegionSummary)
	}

	var requestedURL string
	resManual, err := Fetch(context.Background(), FetchOptions{
		MaxNodes:   10,
		RegionMode: "manual",
		Region:     "jp",
		FetchFunc: func(_ context.Context, rawURL string) (string, error) {
			requestedURL = rawURL
			return sample, nil
		},
	})
	if err != nil {
		t.Fatalf("manual fetch failed: %v", err)
	}
	if !strings.Contains(requestedURL, "/configs/jp/all.txt") {
		t.Fatalf("expected country endpoint, got %s", requestedURL)
	}
	if len(resManual.Nodes) != 3 {
		t.Fatalf("expected 3 routable nodes (excluding 127.0.0.1), got %d", len(resManual.Nodes))
	}
}
