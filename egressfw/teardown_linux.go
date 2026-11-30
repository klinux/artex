//go:build linux

package egressfw

import (
	"errors"
	"fmt"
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

func flushConntrack(f FlowFilter) (int, error) {
	if len(f.Removed) == 0 {
		return 0, nil
	}
	fd, err := openNetlink(unix.NETLINK_NETFILTER)
	if err != nil {
		return 0, fmt.Errorf("ctnetlink: %w", err)
	}
	defer unix.Close(fd)
	var entries []ctEntry
	for try := 1; ; try++ {
		seq := diagSeq.Add(1)
		got, intr, err := ctExchange(fd, encodeCTDumpRequest(f.UID, seq), seq)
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
	for _, e := range selectCTEntries(entries, f) {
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

func destroySockets(f FlowFilter) (int, error) {
	if len(f.Removed) == 0 {
		return 0, nil
	}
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
			for _, a := range selectSockets(answers, proto, f) {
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
