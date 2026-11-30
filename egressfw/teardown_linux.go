//go:build linux

package egressfw

import (
	"errors"
	"fmt"
	"net"
	"time"

	"golang.org/x/sys/unix"
)

// teardownTimeout bounds one netlink read; teardownDumpTries is how often an
// interrupted dump (NLM_F_DUMP_INTR: the table changed while it was walked)
// is started again before the teardown fails.
const (
	teardownTimeout   = 2 * time.Second
	teardownDumpTries = 3
)

func flushConntrack(sel flowSelector) (int, error) {
	fd, err := openNetlink(unix.NETLINK_NETFILTER)
	if err != nil {
		return 0, fmt.Errorf("ctnetlink: %w", err)
	}
	defer unix.Close(fd)
	var entries []ctEntry
	for try := 1; ; try++ {
		seq := diagSeq.Add(1)
		mark, filtered := sel.mark()
		got, intr, err := ctExchange(fd, encodeCTDumpRequest(mark, filtered, seq), seq)
		if err != nil {
			return 0, err
		}
		if !intr {
			entries = got
			break
		}
		if try == teardownDumpTries {
			return 0, errors.New("ctnetlink: the dump was interrupted by concurrent changes (NLM_F_DUMP_INTR), every try")
		}
	}
	n := 0
	var errs []error
	for _, e := range selectCTEntries(entries, sel) {
		seq := diagSeq.Add(1)
		_, _, err := ctExchange(fd, encodeCTDeleteRequest(e, seq), seq)
		switch {
		case err == nil:
			n++
		case errors.Is(err, unix.ENOENT):
			// Gone meanwhile (closed, timed out), or its tuple now names
			// another entry (the id differs): nothing of this flow is left.
		default:
			errs = append(errs, fmt.Errorf("delete the entry to %s: %w", e.dst, err))
		}
	}
	return n, errors.Join(errs...)
}

// ctExchange sends one ctnetlink request and collects its reply: a dump up
// to NLMSG_DONE, a delete up to its ACK. A kernel error code is returned as
// the errno.
func ctExchange(fd int, req []byte, seq uint32) (entries []ctEntry, intr bool, err error) {
	if err := unix.Sendto(fd, req, 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return nil, false, fmt.Errorf("ctnetlink send: %w", err)
	}
	buf := make([]byte, 65536)
	for {
		n, _, flags, from, err := unix.Recvmsg(fd, buf, nil, 0)
		if err != nil {
			if errors.Is(err, unix.EINTR) {
				continue
			}
			return nil, false, fmt.Errorf("ctnetlink receive: %w", err)
		}
		if nl, ok := from.(*unix.SockaddrNetlink); !ok || nl.Pid != 0 {
			continue
		}
		if flags&unix.MSG_TRUNC != 0 {
			return nil, false, errors.New("ctnetlink: truncated reply")
		}
		got, done, errno, gotIntr, err := decodeCTMessages(buf[:n], seq)
		if err != nil {
			return nil, false, err
		}
		entries = append(entries, got...)
		intr = intr || gotIntr
		if done {
			if errno != 0 {
				return nil, intr, fmt.Errorf("netlink: %w", unix.Errno(errno))
			}
			return entries, intr, nil
		}
	}
}

// openNetlink opens a netlink socket of proto with the teardown timeout.
func openNetlink(proto int) (int, error) {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, proto)
	if err != nil {
		return -1, fmt.Errorf("netlink socket: %w", err)
	}
	tv := unix.NsecToTimeval(teardownTimeout.Nanoseconds())
	if err := unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv); err != nil {
		unix.Close(fd)
		return -1, fmt.Errorf("netlink timeout: %w", err)
	}
	if err := unix.Bind(fd, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		unix.Close(fd)
		return -1, fmt.Errorf("netlink bind: %w", err)
	}
	return fd, nil
}

func destroySockets(sel flowSelector) (int, error) {
	fd, err := openDiagSocket()
	if err != nil {
		return 0, err
	}
	defer unix.Close(fd)
	n := 0
	var errs []error
	for _, proto := range []uint8{ipprotoTCP, ipprotoUDP} {
		states := destroyStates
		if proto == ipprotoUDP {
			states = ^uint32(0)
		}
		for _, family := range []uint8{afInet, afInet6} {
			answers, err := sockDump(fd, family, proto, states)
			if err != nil {
				errs = append(errs, err)
				continue
			}
			for _, a := range selectSockets(answers, proto, sel) {
				seq := diagSeq.Add(1)
				err := netlinkAck(fd, encodeSockDestroyRequest(a, proto, seq), seq)
				switch {
				case err == nil:
					n++
				case errors.Is(err, unix.ENOENT):
					// Closed meanwhile, or its cookie changed: gone.
				case errors.Is(err, unix.EOPNOTSUPP):
					return n, ErrDestroyUnsupported
				default:
					errs = append(errs, fmt.Errorf("destroy the socket %s -> %s: %w", a.src, a.dst, err))
				}
			}
		}
	}
	return n, errors.Join(errs...)
}

// sockDump dumps the sockets of family and proto, starting again when the
// dump was interrupted.
func sockDump(fd int, family, proto uint8, states uint32) ([]diagAnswer, error) {
	for try := 1; ; try++ {
		seq := diagSeq.Add(1)
		answers, err := diagExchange(fd, encodeSockDumpRequest(family, proto, states, seq), seq, true)
		if err == nil {
			return answers, nil
		}
		if !errors.Is(err, errDumpInterrupted) || try == teardownDumpTries {
			return nil, err
		}
	}
}

// netlinkAck sends a request asking for an ACK and returns the kernel's
// error code as an errno (nil for the ACK).
func netlinkAck(fd int, req []byte, seq uint32) error {
	_, _, err := ctExchange(fd, req, seq)
	return err
}

func probeTeardown() error {
	fd, err := openNetlink(unix.NETLINK_NETFILTER)
	if err != nil {
		return fmt.Errorf("teardown probe: conntrack netlink: %w", err)
	}
	seq := diagSeq.Add(1)
	_, _, err = ctExchange(fd, encodeCTDumpRequest(^uint32(0), true, seq), seq)
	unix.Close(fd)
	if err != nil {
		return fmt.Errorf("teardown probe: conntrack dump (is nf_conntrack_netlink available?): %w", err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return fmt.Errorf("teardown probe: listen on loopback: %w", err)
	}
	defer ln.Close()
	accepted := make(chan net.Conn, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			c = nil
		}
		accepted <- c
	}()
	cl, err := net.DialTimeout("tcp", ln.Addr().String(), 2*time.Second)
	if err != nil {
		return fmt.Errorf("teardown probe: dial loopback: %w", err)
	}
	defer cl.Close()
	if srv := <-accepted; srv != nil {
		defer srv.Close()
	}
	local := cl.LocalAddr().(*net.TCPAddr).AddrPort()
	remote := cl.RemoteAddr().(*net.TCPAddr).AddrPort()
	answers, err := diagLookup(local, remote, ipprotoTCP)
	if err != nil {
		return fmt.Errorf("teardown probe: look up its own socket: %w", err)
	}
	if len(answers) != 1 {
		return fmt.Errorf("teardown probe: %d answers for its own socket", len(answers))
	}
	dfd, err := openDiagSocket()
	if err != nil {
		return fmt.Errorf("teardown probe: %w", err)
	}
	defer unix.Close(dfd)
	seq = diagSeq.Add(1)
	switch err := netlinkAck(dfd, encodeSockDestroyRequest(answers[0], ipprotoTCP, seq), seq); {
	case errors.Is(err, unix.EOPNOTSUPP):
		return ErrDestroyUnsupported
	case err != nil:
		return fmt.Errorf("teardown probe: SOCK_DESTROY: %w", err)
	}
	_ = cl.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := cl.Read(make([]byte, 1)); !errors.Is(err, unix.ECONNABORTED) {
		return fmt.Errorf("teardown probe: SOCK_DESTROY acknowledged, but the socket reads %v, not ECONNABORTED", err)
	}
	return nil
}
