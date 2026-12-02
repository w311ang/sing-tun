//go:build linux

package ping_test

import (
	"context"
	"net/netip"
	"os"
	"syscall"
	"testing"
	"time"

	"github.com/sagernet/sing-tun/gtcpip/checksum"
	"github.com/sagernet/sing-tun/gtcpip/header"
	"github.com/sagernet/sing-tun/ping"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/logger"

	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

// These tests need a real multi-hop path. Set SING_TUN_TEST_INTERFACE to an
// interface with internet access (the socket is bound to it, which also
// bypasses a VPN on Android) and optionally SING_TUN_TEST_TARGET.
func traceTestSetup(t *testing.T) (func(network, address string, conn syscall.RawConn) error, netip.Addr) {
	iface := os.Getenv("SING_TUN_TEST_INTERFACE")
	if iface == "" {
		t.Skip("SING_TUN_TEST_INTERFACE not set")
	}
	target := netip.MustParseAddr("1.1.1.1")
	if value := os.Getenv("SING_TUN_TEST_TARGET"); value != "" {
		target = netip.MustParseAddr(value)
	}
	controlFunc := func(network, address string, conn syscall.RawConn) error {
		var bindErr error
		err := conn.Control(func(fd uintptr) {
			bindErr = unix.BindToDevice(int(fd), iface)
		})
		if err != nil {
			return err
		}
		return bindErr
	}
	return controlFunc, target
}

func buildEchoRequestTTL(source, destination netip.Addr, identifier, sequence uint16, ttl uint8) *buf.Buffer {
	packet := buildEchoRequest(source, destination, identifier, sequence)
	ipHdr := header.IPv4(packet.Bytes())
	ipHdr.SetTTL(ttl)
	ipHdr.SetChecksum(0)
	ipHdr.SetChecksum(^ipHdr.CalculateChecksum())
	return packet
}

func connectUnprivileged(t *testing.T, controlFunc func(string, string, syscall.RawConn) error, writer ping.PacketWriter) *ping.Destination {
	destination, err := ping.ConnectDestination(context.Background(), logger.NOP(), controlFunc, netip.IPv4Unspecified(), writer, 30*time.Second)
	require.NoError(t, err)
	t.Cleanup(func() { destination.Close() })
	return destination
}

func awaitPacket(t *testing.T, writer *channelWriter) header.IPv4 {
	select {
	case packet := <-writer.packets:
		ipHdr := header.IPv4(packet)
		require.True(t, ipHdr.IsValid(len(packet)))
		require.True(t, ipHdr.IsChecksumValid())
		return ipHdr
	case <-time.After(5 * time.Second):
		t.Fatal("no ICMP packet received")
		return nil
	}
}

func TestUnprivilegedTimeExceeded(t *testing.T) {
	controlFunc, target := traceTestSetup(t)
	client := netip.MustParseAddr("172.19.0.2")
	writer := &channelWriter{packets: make(chan []byte, 16)}
	destination := connectUnprivileged(t, controlFunc, writer)

	require.NoError(t, destination.WritePacket(buildEchoRequestTTL(client, target, 0x4242, 7, 1)))
	ipHdr := awaitPacket(t, writer)
	icmpHdr := header.ICMPv4(ipHdr.Payload())
	require.Equal(t, header.ICMPv4TimeExceeded, icmpHdr.Type())
	require.Equal(t, client, ipHdr.DestinationAddr())
	require.NotEqual(t, target, ipHdr.SourceAddr())
	require.Equal(t, uint16(0xffff), checksum.Checksum(icmpHdr, 0), "outer ICMP checksum")

	innerIPHdr := header.IPv4(icmpHdr.Payload())
	require.Equal(t, client, innerIPHdr.SourceAddr())
	require.Equal(t, target, innerIPHdr.DestinationAddr())
	innerICMP := header.ICMPv4(innerIPHdr[innerIPHdr.HeaderLength():])
	require.Equal(t, header.ICMPv4Echo, innerICMP.Type())
	require.Equal(t, uint16(0x4242), innerICMP.Ident())
	require.Equal(t, uint16(7), innerICMP.Sequence())
	t.Logf("hop 1: %s", ipHdr.SourceAddr())
}

func TestUnprivilegedEchoStillWorks(t *testing.T) {
	controlFunc, target := traceTestSetup(t)
	client := netip.MustParseAddr("172.19.0.2")
	writer := &channelWriter{packets: make(chan []byte, 16)}
	destination := connectUnprivileged(t, controlFunc, writer)

	require.NoError(t, destination.WritePacket(buildEchoRequestTTL(client, target, 0x5151, 1, 64)))
	ipHdr := awaitPacket(t, writer)
	icmpHdr := header.ICMPv4(ipHdr.Payload())
	require.Equal(t, header.ICMPv4EchoReply, icmpHdr.Type())
	require.Equal(t, target, ipHdr.SourceAddr())
	require.Equal(t, client, ipHdr.DestinationAddr())
	require.Equal(t, uint16(0x5151), icmpHdr.Ident())
}

func TestUnprivilegedTrace(t *testing.T) {
	controlFunc, target := traceTestSetup(t)
	client := netip.MustParseAddr("172.19.0.2")
	writer := &channelWriter{packets: make(chan []byte, 16)}
	destination := connectUnprivileged(t, controlFunc, writer)

	var hops int
	for ttl := uint8(1); ttl <= 30; ttl++ {
		require.NoError(t, destination.WritePacket(buildEchoRequestTTL(client, target, 0x6363, uint16(ttl), ttl)))
		select {
		case packet := <-writer.packets:
			ipHdr := header.IPv4(packet)
			icmpHdr := header.ICMPv4(ipHdr.Payload())
			t.Logf("ttl %2d: %-15s type %d", ttl, ipHdr.SourceAddr(), icmpHdr.Type())
			if icmpHdr.Type() == header.ICMPv4EchoReply {
				require.Equal(t, target, ipHdr.SourceAddr())
				require.Greater(t, hops, 0)
				return
			}
			require.Equal(t, header.ICMPv4TimeExceeded, icmpHdr.Type())
			hops++
		case <-time.After(2 * time.Second):
			t.Logf("ttl %2d: *", ttl)
		}
	}
	t.Fatal("target not reached within 30 hops")
}
