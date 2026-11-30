// Package egressfw renders the nftables ruleset that confines the network
// egress of ARTEX task executors. It is a prototype for the design in
// docs/design/task-egress-isolation.md; the server drives it from
// server/egressfirewall.go (phase P3a).
//
// Every agent process of a task runs as that task's own executor uid. The
// root server installs one table (inet family) in the container's network
// namespace. Its output chain sends every socket owned by a policed uid
// (meta skuid) to a chain that accepts only:
//
//   - the ARTEX listeners on loopback (recording proxy, SOCKS5, CDP proxy,
//     DNS stub), which apply the target gate per connection;
//   - DNS to the configured resolvers (or, in redirect mode, every port-53
//     packet is translated to the DNS stub before the filter sees it);
//   - the addresses (and optionally protocol/port) the task's scope and pins
//     allow, looked up in sets that belong to that task alone.
//
// Everything else is rejected, including an uid of the policed range that has
// no chain yet: the ruleset fails closed. Per-task state lives in per-task
// sets and a per-task chain reached through a uid → verdict map, so a task's
// allow list can be replaced atomically (RenderTaskUpdate) without touching
// any other task, and a task is removed without a window (RenderTaskRemove).
//
// Before that dispatch, for every uid and in every mode (Audit included), the
// output chain binds each SOCKS5 UDP relay socket to its association's owner
// (Config.RelayUDP, RenderRelays): UDP to a relay address is accepted from a
// socket of the owner's uid and dropped from any other, judged on the socket
// that sends the packet, at send time.
//
// The output chain also sets the conntrack mark of every new policed flow to
// its socket's uid. After a revocation FlushConntrack and DestroySockets end
// the uid's direct flows to the removed destinations (ctnetlink by mark,
// sock_diag SOCK_DESTROY).
//
// The package only renders text for `nft -f -`; Apply runs it. SocketOwner
// maps an accepted loopback connection to the uid of the client socket
// (NETLINK_SOCK_DIAG exact lookup, fail closed), the kernel-backed task
// attribution the proxies need.
package egressfw
