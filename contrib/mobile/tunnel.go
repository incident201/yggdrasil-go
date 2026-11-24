package mobile

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"sync"
)

const (
	ipv6HeaderLen = 40
	udpHeaderLen  = 8
	udpProto      = 17
)

var tunnelPacketBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, 65535)
		return &b
	},
}

type tunnelTuple struct {
	localIP    net.IP
	remoteIP   net.IP
	localPort  uint16
	remotePort uint16
}

func (m *Yggdrasil) OpenTunnel(remoteAddr string, remotePort int, localPort int) error {
	if m.core == nil || m.iprwc == nil {
		return errors.New("yggdrasil node is not started")
	}
	if remotePort <= 0 || remotePort > 65535 {
		return fmt.Errorf("remote port out of range: %d", remotePort)
	}
	if localPort <= 0 || localPort > 65535 {
		return fmt.Errorf("local port out of range: %d", localPort)
	}
	ip := net.ParseIP(remoteAddr)
	if ip == nil {
		return fmt.Errorf("invalid remote IP address: %s", remoteAddr)
	}
	if ip.To4() != nil {
		return fmt.Errorf("remote address must be IPv6: %s", remoteAddr)
	}
	ip = ip.To16()
	if ip == nil {
		return fmt.Errorf("invalid remote IPv6 address: %s", remoteAddr)
	}

	m.tunnelMu.Lock()
	m.tunnelRemoteIP = append(net.IP(nil), ip...)
	m.tunnelRemotePort = uint16(remotePort)
	m.tunnelLocalPort = uint16(localPort)
	m.tunnelEnabled = true
	m.tunnelMu.Unlock()
	return nil
}

func (m *Yggdrasil) CloseTunnel() error {
	m.tunnelMu.Lock()
	m.tunnelEnabled = false
	m.tunnelRemoteIP = nil
	m.tunnelRemotePort = 0
	m.tunnelLocalPort = 0
	m.tunnelMu.Unlock()
	return nil
}

func (m *Yggdrasil) SendTunnelBuffer(p []byte, length int) error {
	tuple, err := m.getTunnelTuple()
	if err != nil {
		return err
	}
	if len(p) < length || length < 0 {
		return fmt.Errorf("invalid payload length: %d", length)
	}
	packet, err := buildIPv6UDPPacket(tuple.localIP, tuple.remoteIP, tuple.localPort, tuple.remotePort, p[:length], int(m.iprwc.MTU()))
	if err != nil {
		return err
	}
	n, err := m.iprwc.Write(packet)
	if err != nil {
		return err
	}
	if n != len(packet) {
		return fmt.Errorf("short write: %d/%d", n, len(packet))
	}
	return nil
}

func (m *Yggdrasil) RecvTunnelBuffer(buf []byte) (int, error) {
	if _, err := m.getTunnelTuple(); err != nil {
		return 0, err
	}

	bufPtr := tunnelPacketBufPool.Get().(*[]byte)
	packetBuf := *bufPtr
	defer tunnelPacketBufPool.Put(bufPtr)

	for {
		n, err := m.iprwc.Read(packetBuf)
		if err != nil {
			return 0, err
		}
		tuple, err := m.getTunnelTuple()
		if err != nil {
			return 0, err
		}
		payload, match, err := parseMatchingTunnelPayload(packetBuf[:n], tuple)
		if err != nil || !match {
			continue
		}
		if len(payload) > len(buf) {
			return 0, fmt.Errorf("payload size %d exceeds buffer size %d", len(payload), len(buf))
		}
		copy(buf, payload)
		return len(payload), nil
	}
}

func (m *Yggdrasil) getTunnelTuple() (tunnelTuple, error) {
	if m.core == nil || m.iprwc == nil {
		return tunnelTuple{}, errors.New("yggdrasil node is not started")
	}
	m.tunnelMu.RLock()
	enabled := m.tunnelEnabled
	remoteIP := append(net.IP(nil), m.tunnelRemoteIP...)
	remotePort := m.tunnelRemotePort
	localPort := m.tunnelLocalPort
	m.tunnelMu.RUnlock()
	if !enabled {
		return tunnelTuple{}, errors.New("tunnel is not open")
	}
	if remoteIP == nil {
		return tunnelTuple{}, errors.New("tunnel remote address is not set")
	}
	addr := m.core.Address()
	localIP := append(net.IP(nil), addr[:]...)
	return tunnelTuple{
		localIP:    localIP,
		remoteIP:   remoteIP,
		localPort:  localPort,
		remotePort: remotePort,
	}, nil
}

func buildIPv6UDPPacket(srcIP, dstIP net.IP, srcPort, dstPort uint16, payload []byte, mtu int) ([]byte, error) {
	src := srcIP.To16()
	dst := dstIP.To16()
	if src == nil || dst == nil || srcIP.To4() != nil || dstIP.To4() != nil {
		return nil, errors.New("src/dst must be IPv6 addresses")
	}
	udpLen := udpHeaderLen + len(payload)
	if udpLen > 65535 {
		return nil, fmt.Errorf("UDP payload too large: %d", len(payload))
	}
	totalLen := ipv6HeaderLen + udpLen
	if mtu > 0 && totalLen > mtu {
		return nil, fmt.Errorf("packet size %d exceeds MTU %d", totalLen, mtu)
	}

	packet := make([]byte, totalLen)
	packet[0] = 0x60
	binary.BigEndian.PutUint16(packet[4:6], uint16(udpLen))
	packet[6] = udpProto
	packet[7] = 64
	copy(packet[8:24], src)
	copy(packet[24:40], dst)

	udp := packet[ipv6HeaderLen:]
	binary.BigEndian.PutUint16(udp[0:2], srcPort)
	binary.BigEndian.PutUint16(udp[2:4], dstPort)
	binary.BigEndian.PutUint16(udp[4:6], uint16(udpLen))
	copy(udp[udpHeaderLen:], payload)

	checksum := udpChecksum(packet[8:24], packet[24:40], udp)
	if checksum == 0 {
		checksum = 0xffff
	}
	binary.BigEndian.PutUint16(udp[6:8], checksum)
	return packet, nil
}

func parseMatchingTunnelPayload(packet []byte, tuple tunnelTuple) ([]byte, bool, error) {
	if len(packet) < ipv6HeaderLen+udpHeaderLen {
		return nil, false, errors.New("packet too short")
	}
	if packet[0]>>4 != 6 {
		return nil, false, errors.New("not an IPv6 packet")
	}
	if packet[6] != udpProto {
		return nil, false, errors.New("not a UDP packet")
	}

	ipv6PayloadLen := int(binary.BigEndian.Uint16(packet[4:6]))
	if ipv6PayloadLen < udpHeaderLen || len(packet) < ipv6HeaderLen+ipv6PayloadLen {
		return nil, false, errors.New("invalid IPv6 payload length")
	}
	udp := packet[ipv6HeaderLen : ipv6HeaderLen+ipv6PayloadLen]
	udpLen := int(binary.BigEndian.Uint16(udp[4:6]))
	if udpLen < udpHeaderLen || udpLen > len(udp) {
		return nil, false, errors.New("invalid UDP length")
	}
	udp = udp[:udpLen]

	if binary.BigEndian.Uint16(udp[6:8]) == 0 {
		return nil, false, errors.New("UDP checksum must not be zero in IPv6")
	}
	if udpChecksum(packet[8:24], packet[24:40], udp) != 0 {
		return nil, false, errors.New("invalid UDP checksum")
	}

	dst := net.IP(packet[24:40])
	src := net.IP(packet[8:24])
	srcPort := binary.BigEndian.Uint16(udp[0:2])
	dstPort := binary.BigEndian.Uint16(udp[2:4])

	if !dst.Equal(tuple.localIP) || !src.Equal(tuple.remoteIP) || srcPort != tuple.remotePort || dstPort != tuple.localPort {
		return nil, false, nil
	}

	return udp[udpHeaderLen:], true, nil
}

func udpChecksum(src, dst, udp []byte) uint16 {
	sum := uint32(0)
	for i := 0; i < 16; i += 2 {
		sum += uint32(binary.BigEndian.Uint16(src[i : i+2]))
		sum += uint32(binary.BigEndian.Uint16(dst[i : i+2]))
	}
	sum += uint32(len(udp))
	sum += uint32(udpProto)

	for i := 0; i+1 < len(udp); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(udp[i : i+2]))
	}
	if len(udp)%2 == 1 {
		sum += uint32(udp[len(udp)-1]) << 8
	}

	for (sum >> 16) != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}
