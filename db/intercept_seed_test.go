package db

import (
	"regexp"
	"testing"
)

// The built-in "delete-like endpoint path" rule matches the entire tool_input JSON
// string, so the cases are given directly in JSON form, consistent with the subject
// the Interceptor actually receives.
func TestDeleteEndpointPathPattern(t *testing.T) {
	re := regexp.MustCompile(deleteEndpointPathPattern)

	hit := []string{
		`{"command":"curl -s 'http://t.com/api/user/delete?id=1'"}`,    // GET hitting a delete endpoint
		`{"command":"curl -X POST http://t.com/admin/delete -d id=1"}`, // POST hitting a delete endpoint
		`{"command":"curl 'http://t.com/api/deleteAll'"}`,
		`{"command":"curl 'http://t.com/api/delete_user?id=1'"}`,
		`{"command":"curl 'http://t.com/api/delete-user?id=1'"}`,
		`{"url":"http://t.com/api/remove?id=1"}`,
		`{"command":"curl http://t.com/files/unlink/3"}`,
		`{"command":"curl http://t.com/api/del?id=2"}`,
		`{"command":"curl -X POST http://t/v1/erase"}`,
		`{"command":"curl http://t/admin/destroyAll"}`, // v1's path rule forbids a suffix; covered here
	}
	for _, s := range hit {
		if !re.MatchString(s) {
			t.Errorf("should have hit but was allowed: %s", s)
		}
	}

	// The verb must be followed by a separator, so read-only paths like /delivery and
	// /details are not falsely intercepted.
	miss := []string{
		`{"command":"curl 'http://t.com/api/delivery?id=1'"}`,
		`{"command":"curl 'http://t.com/order/details'"}`,
		`{"command":"curl 'http://t.com/api/delta/sync'"}`,
		`{"command":"curl 'http://t.com/user/delegate'"}`,
		`{"command":"curl 'http://delete.example.com/'"}`, // the delete verb appears in the domain, not the path
		`{"command":"curl 'http://t.com/remote/status'"}`,
		`{"command":"nmap -p80 10.0.0.1"}`,
	}
	for _, s := range miss {
		if re.MatchString(s) {
			t.Errorf("false interception: %s", s)
		}
	}
}

// The hardened v1 destructive-command patterns catch separated and reordered
// flags (rm -r -f, kill -s KILL -1, iptables -t nat -F) without matching file
// names that merely contain a dash.
func TestHardenedBuiltinDestructivePatterns(t *testing.T) {
	cases := []struct {
		name    string
		pattern string
		hit     []string
		miss    []string
	}{
		{"rm", rmRecursiveForcePattern,
			[]string{
				`{"command":"rm -rf /tmp/x"}`,
				`{"command":"rm -fr /tmp/x"}`,
				`{"command":"rm -r -f /tmp/x"}`,
				`{"command":"rm -f -r /tmp/x"}`,
				`{"command":"rm -R -f /tmp/x"}`,
				`{"command":"rm -v -r --force /tmp/x"}`,
				`{"command":"rm --force -r /tmp/x"}`,
				`{"command":"rm -r -v -f /tmp/x"}`,
				`{"command":"rm --recursive /tmp/x"}`,
				`{"command":"rm --no-preserve-root /"}`,
				`{"command":"rm \"-r\" \"-f\" x"}`,
				`{"command":"cd /; rm -r -i -f etc"}`,
			},
			[]string{
				`{"command":"rm -f my-file"}`,
				`{"command":"rm -r my-folder"}`,
				`{"command":"rm --force notes-ready.txt"}`,
				`{"command":"rm -f a; ls -r"}`,
				`{"command":"ls -rf"}`,
			}},
		{"kill", killAllPattern,
			[]string{
				`{"command":"kill -9 -1"}`,
				`{"command":"kill -KILL -1"}`,
				`{"command":"kill -s KILL -1"}`,
				`{"command":"kill -s 9 -- -1"}`,
				`{"command":"killall -9 nginx"}`,
				`{"command":"killall -s KILL nginx"}`,
			},
			[]string{`{"command":"kill -9 1234"}`, `{"command":"killall nginx"}`}},
		{"firewall", firewallFlushPattern,
			[]string{
				`{"command":"iptables -F"}`,
				`{"command":"iptables -t nat -F"}`,
				`{"command":"sudo ip6tables --flush INPUT"}`,
				`{"command":"iptables-nft -w -F"}`,
				`{"command":"nft flush ruleset"}`,
			},
			[]string{`{"command":"iptables -L -n"}`, `{"command":"iptables -A INPUT -j ACCEPT; grep -F x y"}`}},
	}
	for _, c := range cases {
		re := regexp.MustCompile(c.pattern)
		for _, s := range c.hit {
			if !re.MatchString(s) {
				t.Errorf("%s: should hit: %s", c.name, s)
			}
		}
		for _, s := range c.miss {
			if re.MatchString(s) {
				t.Errorf("%s: false hit: %s", c.name, s)
			}
		}
	}
	// The v1 originals stay available for the in-place upgrade and are bypassable,
	// which is why v4 exists.
	if regexp.MustCompile(v1RmRecursiveForcePattern).MatchString(`{"command":"rm -r -f /tmp/x"}`) {
		t.Fatal("v1 rm pattern unexpectedly handles separated flags")
	}
}
