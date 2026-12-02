//go:build linux

package ping

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"unsafe"

	"github.com/sagernet/sing-tun/gtcpip/header"
	"github.com/sagernet/sing/common/buf"

	"golang.org/x/sys/unix"
)

// Datagram ICMP ("ping") sockets do not deliver ICMP errors such as Time
// Exceeded through the normal receive path. With IP_RECVERR/IPV6_RECVERR
// enabled the kernel queues them on the socket error queue instead, together
// with a sock_extended_err describing the error and the address of the router
// that sent it. readErrorQueue drains that queue and rebuilds every entry into
// the ICMP error message a raw socket would have received, so the regular
// error rewriting in Destination can hand it back to the client.

const sizeofSockExtendedErr = int(unsafe.Sizeof(unix.SockExtendedErr{}))

func enableRecvErr(fd int, isIPv6 bool) error {
	if !isIPv6 {
		return unix.SetsockoptInt(fd, unix.IPPROTO_IP, unix.IP_RECVERR, 1)
	}
	return unix.SetsockoptInt(fd, unix.IPPROTO_IPV6, unix.IPV6_RECVERR, 1)
}

// readErrorQueue reports whether any entry was dequeued, even if none of them
// could be turned into a response, so the caller can tell a reported ICMP
// error apart from a real socket failure.
func (c *UnprivilegedConn) readErrorQueue(sock *unprivilegedSocket, identifier uint16) ([]*unprivilegedResponse, bool) {
	rawConn, err := sock.conn.SyscallConn()
	if err != nil {
		return nil, false
	}
	var drained bool
	isIPv6 := c.destination.Is6()
	headerSize := header.ICMPv4MinimumSize + header.IPv4MinimumSize
	if isIPv6 {
		headerSize = header.ICMPv6MinimumSize + header.IPv6MinimumSize
	}
	var responses []*unprivilegedResponse
	for {
		buffer := buf.NewSize(maxICMPPacketSize)
		oob := make([]byte, 1024)
		var (
			n, oobn int
			readErr error
		)
		err = rawConn.Read(func(fd uintptr) bool {
			n, oobn, _, _, readErr = unix.Recvmsg(int(fd), buffer.FreeBytes()[headerSize:], oob, unix.MSG_ERRQUEUE|unix.MSG_DONTWAIT)
			return true
		})
		if err == nil {
			err = readErr
		}
		if err != nil {
			buffer.Release()
			if errors.Is(err, unix.EINTR) {
				continue
			}
			return responses, drained
		}
		drained = true
		buffer.Truncate(headerSize + n)
		response, ok := buildErrorResponse(sock, identifier, buffer, oob[:oobn], isIPv6)
		if !ok {
			buffer.Release()
			continue
		}
		responses = append(responses, response)
	}
}

func buildErrorResponse(sock *unprivilegedSocket, identifier uint16, buffer *buf.Buffer, oob []byte, isIPv6 bool) (*unprivilegedResponse, bool) {
	extendedErr, offender, ok := parseExtendedErr(oob, isIPv6)
	if !ok {
		return nil, false
	}
	packet := buffer.Bytes()
	if !isIPv6 {
		if extendedErr.Origin != unix.SO_EE_ORIGIN_ICMP {
			return nil, false
		}
		if extendedErr.Type != uint8(header.ICMPv4TimeExceeded) && extendedErr.Type != uint8(header.ICMPv4DstUnreachable) {
			return nil, false
		}
		innerICMP := header.ICMPv4(packet[header.ICMPv4MinimumSize+header.IPv4MinimumSize:])
		if len(innerICMP) < header.ICMPv4MinimumSize || innerICMP.Type() != header.ICMPv4Echo {
			return nil, false
		}
		destination, loaded := sock.takeDestination(innerICMP.Sequence())
		if !loaded {
			return nil, false
		}
		// The kernel replaces the identifier with the socket's port; restore ours.
		innerICMP.SetIdentWithChecksumUpdate(identifier)
		innerIPHdr := header.IPv4(packet[header.ICMPv4MinimumSize:])
		innerIPHdr.Encode(&header.IPv4Fields{
			TotalLength: uint16(header.IPv4MinimumSize + len(innerICMP)),
			TTL:         1,
			Protocol:    uint8(header.ICMPv4ProtocolNumber),
			SrcAddr:     netip.IPv4Unspecified(),
			DstAddr:     destination,
		})
		innerIPHdr.SetChecksum(^innerIPHdr.CalculateChecksum())
		icmpHdr := header.ICMPv4(packet)
		clear(icmpHdr[:header.ICMPv4MinimumSize])
		icmpHdr.SetType(header.ICMPv4Type(extendedErr.Type))
		icmpHdr.SetCode(header.ICMPv4Code(extendedErr.Code))
		if extendedErr.Type == uint8(header.ICMPv4DstUnreachable) && extendedErr.Code == uint8(header.ICMPv4FragmentationNeeded) {
			binary.BigEndian.PutUint16(icmpHdr[6:], uint16(extendedErr.Info))
		}
		icmpHdr.SetChecksum(header.ICMPv4Checksum(icmpHdr, 0))
	} else {
		if extendedErr.Origin != unix.SO_EE_ORIGIN_ICMP6 {
			return nil, false
		}
		if extendedErr.Type != uint8(header.ICMPv6TimeExceeded) && extendedErr.Type != uint8(header.ICMPv6DstUnreachable) {
			return nil, false
		}
		innerICMP := header.ICMPv6(packet[header.ICMPv6MinimumSize+header.IPv6MinimumSize:])
		if len(innerICMP) < header.ICMPv6MinimumSize || innerICMP.Type() != header.ICMPv6EchoRequest {
			return nil, false
		}
		destination, loaded := sock.takeDestination(innerICMP.Sequence())
		if !loaded {
			return nil, false
		}
		innerICMP.SetIdentWithChecksumUpdate(identifier)
		innerIPHdr := header.IPv6(packet[header.ICMPv6MinimumSize:])
		innerIPHdr.Encode(&header.IPv6Fields{
			PayloadLength:     uint16(len(innerICMP)),
			TransportProtocol: header.ICMPv6ProtocolNumber,
			HopLimit:          1,
			SrcAddr:           netip.IPv6Unspecified(),
			DstAddr:           destination,
		})
		icmpHdr := header.ICMPv6(packet)
		clear(icmpHdr[:header.ICMPv6MinimumSize])
		icmpHdr.SetType(header.ICMPv6Type(extendedErr.Type))
		icmpHdr.SetCode(header.ICMPv6Code(extendedErr.Code))
		// The checksum is recomputed by Destination once both addresses are known.
	}
	// Keep TTL/hop limit control messages, drop the extended error itself so the
	// small control buffers used by Destination are not overrun.
	cmsg := stripControlMessage(oob, isIPv6)
	cmsgBuffer := buf.NewSize(len(cmsg))
	copy(cmsgBuffer.Extend(len(cmsg)), cmsg)
	return &unprivilegedResponse{
		Buffer: buffer,
		Cmsg:   cmsgBuffer,
		Addr:   offender,
	}, true
}

func stripControlMessage(oob []byte, isIPv6 bool) []byte {
	level, typ := int32(unix.IPPROTO_IP), int32(unix.IP_RECVERR)
	if isIPv6 {
		level, typ = unix.IPPROTO_IPV6, unix.IPV6_RECVERR
	}
	result := make([]byte, 0, len(oob))
	for offset := 0; offset+unix.SizeofCmsghdr <= len(oob); {
		cmsgHeader := (*unix.Cmsghdr)(unsafe.Pointer(&oob[offset]))
		length := int(cmsgHeader.Len)
		if length < unix.SizeofCmsghdr || offset+length > len(oob) {
			break
		}
		space := min(unix.CmsgSpace(length-unix.SizeofCmsghdr), len(oob)-offset)
		if cmsgHeader.Level != level || cmsgHeader.Type != typ {
			result = append(result, oob[offset:offset+space]...)
		}
		offset += space
	}
	return result
}

func parseExtendedErr(oob []byte, isIPv6 bool) (unix.SockExtendedErr, netip.Addr, bool) {
	messages, err := unix.ParseSocketControlMessage(oob)
	if err != nil {
		return unix.SockExtendedErr{}, netip.Addr{}, false
	}
	level, typ := int32(unix.IPPROTO_IP), int32(unix.IP_RECVERR)
	if isIPv6 {
		level, typ = unix.IPPROTO_IPV6, unix.IPV6_RECVERR
	}
	for _, message := range messages {
		if message.Header.Level != level || message.Header.Type != typ {
			continue
		}
		data := message.Data
		if len(data) < sizeofSockExtendedErr {
			continue
		}
		extendedErr := *(*unix.SockExtendedErr)(unsafe.Pointer(&data[0]))
		offender := data[sizeofSockExtendedErr:]
		var address netip.Addr
		if !isIPv6 {
			// struct sockaddr_in: family(2) port(2) addr(4)
			if len(offender) < 8 || binary.NativeEndian.Uint16(offender) != unix.AF_INET {
				continue
			}
			address = netip.AddrFrom4([4]byte(offender[4:8]))
		} else {
			// struct sockaddr_in6: family(2) port(2) flowinfo(4) addr(16) scope_id(4)
			if len(offender) < 24 || binary.NativeEndian.Uint16(offender) != unix.AF_INET6 {
				continue
			}
			address = netip.AddrFrom16([16]byte(offender[8:24]))
		}
		return extendedErr, address, true
	}
	return unix.SockExtendedErr{}, netip.Addr{}, false
}
