//go:build !linux

package ping

func enableRecvErr(fd int, isIPv6 bool) error {
	return nil
}

func (c *UnprivilegedConn) readErrorQueue(sock *unprivilegedSocket, identifier uint16) ([]*unprivilegedResponse, bool) {
	return nil, false
}
