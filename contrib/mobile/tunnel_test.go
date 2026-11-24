package mobile

import (
	"encoding/binary"
	"net"
	"testing"
)

func TestBuildIPv6UDPPacket(t *testing.T) {
	src := net.ParseIP("200:1111::1")
	dst := net.ParseIP("200:2222::2")
	payload := []byte{1, 2, 3, 4}

	packet, err := buildIPv6UDPPacket(src, dst, 1111, 2222, payload, 1500)
	if err != nil {
		t.Fatalf("buildIPv6UDPPacket returned error: %v", err)
	}
	if len(packet) != ipv6HeaderLen+udpHeaderLen+len(payload) {
		t.Fatalf("unexpected packet length: %d", len(packet))
	}
	if packet[0]>>4 != 6 {
		t.Fatalf("unexpected IP version: %d", packet[0]>>4)
	}
	if packet[6] != udpProto {
		t.Fatalf("unexpected next header: %d", packet[6])
	}
	if got := binary.BigEndian.Uint16(packet[40:42]); got != 1111 {
		t.Fatalf("unexpected source port: %d", got)
	}
	if got := binary.BigEndian.Uint16(packet[42:44]); got != 2222 {
		t.Fatalf("unexpected destination port: %d", got)
	}
}

func TestParseMatchingTunnelPayload(t *testing.T) {
	tuple := tunnelTuple{
		localIP:    net.ParseIP("200:1111::1").To16(),
		remoteIP:   net.ParseIP("200:2222::2").To16(),
		localPort:  12345,
		remotePort: 23456,
	}
	payload := []byte("hello tunnel")

	packet, err := buildIPv6UDPPacket(tuple.remoteIP, tuple.localIP, tuple.remotePort, tuple.localPort, payload, 1500)
	if err != nil {
		t.Fatalf("buildIPv6UDPPacket returned error: %v", err)
	}

	gotPayload, match, err := parseMatchingTunnelPayload(packet, tuple)
	if err != nil {
		t.Fatalf("parseMatchingTunnelPayload returned error: %v", err)
	}
	if !match {
		t.Fatalf("expected packet to match tunnel tuple")
	}
	if string(gotPayload) != string(payload) {
		t.Fatalf("unexpected payload: %q", string(gotPayload))
	}
}

func TestParseMatchingTunnelPayloadRejectsWrongTuple(t *testing.T) {
	tuple := tunnelTuple{
		localIP:    net.ParseIP("200:1111::1").To16(),
		remoteIP:   net.ParseIP("200:2222::2").To16(),
		localPort:  12345,
		remotePort: 23456,
	}
	payload := []byte("hello")

	packet, err := buildIPv6UDPPacket(tuple.remoteIP, tuple.localIP, tuple.remotePort, tuple.localPort, payload, 1500)
	if err != nil {
		t.Fatalf("buildIPv6UDPPacket returned error: %v", err)
	}

	wrongTuple := tuple
	wrongTuple.remotePort = 9999
	_, match, err := parseMatchingTunnelPayload(packet, wrongTuple)
	if err != nil {
		t.Fatalf("parseMatchingTunnelPayload returned error: %v", err)
	}
	if match {
		t.Fatalf("expected packet not to match wrong tuple")
	}
}

func TestUDPChecksumValidation(t *testing.T) {
	src := net.ParseIP("200:1111::1")
	dst := net.ParseIP("200:2222::2")
	payload := []byte{9, 8, 7}

	packet, err := buildIPv6UDPPacket(src, dst, 1000, 2000, payload, 1500)
	if err != nil {
		t.Fatalf("buildIPv6UDPPacket returned error: %v", err)
	}
	udp := packet[ipv6HeaderLen:]
	if got := udpChecksum(packet[8:24], packet[24:40], udp); got != 0 {
		t.Fatalf("expected checksum validation to return 0, got %x", got)
	}
}

func TestParseMatchingTunnelPayloadRejectsZeroChecksum(t *testing.T) {
	tuple := tunnelTuple{
		localIP:    net.ParseIP("200:1111::1").To16(),
		remoteIP:   net.ParseIP("200:2222::2").To16(),
		localPort:  12345,
		remotePort: 23456,
	}
	packet, err := buildIPv6UDPPacket(tuple.remoteIP, tuple.localIP, tuple.remotePort, tuple.localPort, []byte("test"), 1500)
	if err != nil {
		t.Fatalf("buildIPv6UDPPacket returned error: %v", err)
	}
	// Zero out UDP checksum field (illegal in IPv6 per RFC 8200).
	packet[ipv6HeaderLen+6] = 0
	packet[ipv6HeaderLen+7] = 0

	if _, match, err := parseMatchingTunnelPayload(packet, tuple); err == nil || match {
		t.Fatalf("expected zero checksum packet to be rejected, got match=%v err=%v", match, err)
	}
}
