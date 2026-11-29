package execid

import (
	"strings"
	"testing"
)

const sampleMountInfo = `22 1 0:21 / / rw,relatime - overlay overlay rw,lowerdir=/l,upperdir=/u,workdir=/w
23 22 0:22 / /proc rw,nosuid,nodev,noexec,relatime - proc proc rw
24 22 0:23 / /dev rw,nosuid - tmpfs tmpfs rw,size=65536k,mode=755
25 24 0:24 / /dev/pts rw,nosuid,noexec,relatime - devpts devpts rw,gid=5,mode=620,ptmxmode=666
26 24 0:25 / /dev/mqueue rw,nosuid,nodev,noexec,relatime - mqueue mqueue rw
27 22 0:26 / /sys ro,nosuid,nodev,noexec,relatime - sysfs sysfs ro
28 24 0:27 / /dev/shm rw,nosuid,nodev,noexec,relatime - tmpfs shm rw,size=65536k
29 22 8:1 /var/lib/docker/volumes/data/_data /data rw,relatime - ext4 /dev/sda1 rw
30 22 8:1 /etc/hosts /etc/hosts rw,relatime - ext4 /dev/sda1 rw
31 22 8:1 /srv/ro /opt/tools ro,relatime - ext4 /dev/sda1 rw
32 22 8:2 / /mnt/with\040space rw - ext4 /dev/sdb rw
33 22 8:3 / /mnt/super-ro rw - ext4 /dev/sdc ro
34 22 0:28 / /tmp rw - tmpfs tmpfs rw
35 22 0:29 / /tmp ro - tmpfs tmpfs ro
`

func TestParseMountInfo(t *testing.T) {
	mounts, err := ParseMountInfo([]byte(sampleMountInfo))
	if err != nil {
		t.Fatal(err)
	}
	if len(mounts) != 14 {
		t.Fatalf("mounts: %d", len(mounts))
	}
	if m := mounts[10]; m.Point != "/mnt/with space" || !m.Writable() {
		t.Fatalf("escaped mount: %+v", m)
	}
	if m := mounts[11]; !m.ReadOnly {
		t.Fatalf("superblock ro not seen: %+v", m)
	}
	w := walkOfMounts(mounts)
	got := strings.Join(w.Roots, " ")
	want := "/ /dev /dev/mqueue /dev/shm /data /etc/hosts /mnt/with space"
	if got != want {
		t.Fatalf("roots = %q, want %q", got, want)
	}
	for _, p := range []string{"/proc", "/sys", "/opt/tools", "/dev/pts", "/tmp", "/data"} {
		if !w.Skip[p] {
			t.Errorf("%s not skipped inside its parent", p)
		}
	}
	for _, bad := range []string{"", "1 2 3", "22 1 0:21 / / rw shared:1 overlay overlay rw",
		// Truncated right after the source: no super options. With optional
		// fields the line still has 10 fields.
		"22 1 0:21 / / rw shared:1 master:2 - overlay overlay"} {
		if _, err := ParseMountInfo([]byte(bad)); err == nil {
			t.Errorf("malformed mountinfo %q accepted", bad)
		}
	}
}

func TestDisposableRoots(t *testing.T) {
	mounts, err := ParseMountInfo([]byte(sampleMountInfo))
	if err != nil {
		t.Fatal(err)
	}
	// /tmp is a read-only tmpfs there (the last mount wins): not disposable.
	if got, want := strings.Join(DisposableRoots(mounts), " "), "/var/tmp /dev/shm /dev/mqueue"; got != want {
		t.Fatalf("disposable = %q, want %q", got, want)
	}
	for _, c := range []struct{ table, want string }{
		// The container: /tmp and /var/tmp on the root overlay, /dev/shm a tmpfs.
		{`1 0 0:1 / / rw - overlay overlay rw
2 1 0:2 / /dev/shm rw - tmpfs shm rw
3 1 0:3 / /dev/mqueue rw - mqueue mqueue rw
`, "/tmp /var/tmp /dev/shm /dev/mqueue"},
		// /tmp a tmpfs; /var an operator volume, so /var/tmp is on it; /dev/shm
		// bind-mounted from a host disk.
		{`1 0 0:1 / / rw - overlay overlay rw
2 1 0:2 / /tmp rw - tmpfs tmpfs rw
3 1 8:1 /vol /var rw - ext4 /dev/sda1 rw
4 1 8:1 /shm /dev/shm rw - ext4 /dev/sda1 rw
`, "/tmp"},
		// /tmp bind-mounted from an operator volume; a read-only root.
		{`1 0 0:1 / / ro - overlay overlay rw
2 1 8:1 /host-tmp /tmp rw - ext4 /dev/sda1 rw
`, ""},
	} {
		mounts, err := ParseMountInfo([]byte(c.table))
		if err != nil {
			t.Fatal(err)
		}
		if got := strings.Join(DisposableRoots(mounts), " "); got != c.want {
			t.Errorf("disposable of\n%s= %q, want %q", c.table, got, c.want)
		}
	}
	root := []Mount{{Point: "/", FSType: "overlay"}}
	d := NewDisposableAt([]string{"/tmp", "/dev/shm"}, root)
	for p, want := range map[string]bool{"/tmp/x": true, "/tmp/a/b": true, "/tmp": false, "/tmpx/y": false,
		"/dev/shm/q": true, "/dev": false, "/data/x": false, "/var/tmp/x": false} {
		if got := d.Contains(p); got != want {
			t.Errorf("Contains(%q) = %v", p, got)
		}
	}
	if NewDisposableAt([]string{"/"}, root).Contains("/etc/passwd") {
		t.Error("/ made everything disposable")
	}
	if NewDisposableAt([]string{"/tmp"}, nil).Contains("/tmp/x") {
		t.Error("a root no mount holds approved a path")
	}
}

// A mount nested under an approved root is another writable mount: scan-only,
// even though its paths start with the root (review of #17).
func TestDisposableNestedMounts(t *testing.T) {
	for _, c := range []struct {
		name, table string
		want        map[string]bool
	}{
		{"operator volume under /tmp on the root overlay", `1 0 0:1 / / rw - overlay overlay rw
2 1 8:1 /ws /tmp/workspace rw - ext4 /dev/sda1 rw
3 1 0:2 / /dev/shm rw - tmpfs shm rw
4 3 8:1 /vol /dev/shm/vol rw - ext4 /dev/sda1 rw
5 1 0:3 / /dev/mqueue rw - mqueue mqueue rw
`, map[string]bool{
			"/tmp/scratch":              true,
			"/tmp/workspace":            false, // the nested mount point itself
			"/tmp/workspace/task-owned": false,
			"/tmp/workspace/a/b":        false,
			"/tmp/workspaceX/f":         true, // a sibling on the root fs, not the volume
			"/dev/shm/seg":              true,
			"/dev/shm/vol/task-owned":   false,
			"/dev/mqueue/q":             true,
		}},
		{"tmpfs /tmp with a nested volume", `1 0 0:1 / / rw - overlay overlay rw
2 1 0:2 / /tmp rw - tmpfs tmpfs rw
3 2 8:1 /ws /tmp/workspace rw - ext4 /dev/sda1 rw
`, map[string]bool{
			"/tmp/scratch":              true,
			"/tmp/workspace/task-owned": false,
		}},
		{"nested tmpfs under /tmp is not approved by /tmp", `1 0 0:1 / / rw - overlay overlay rw
2 1 0:4 / /tmp/cache rw - tmpfs tmpfs rw
`, map[string]bool{
			"/tmp/f":       true,
			"/tmp/cache/f": false,
		}},
	} {
		mounts, err := ParseMountInfo([]byte(c.table))
		if err != nil {
			t.Fatal(err)
		}
		d := NewDisposable(mounts)
		for p, want := range c.want {
			if got := d.Contains(p); got != want {
				t.Errorf("%s: Contains(%q) = %v, want %v (roots %v)", c.name, p, got, want, d.Roots())
			}
		}
	}
}

func TestParseSysVIPC(t *testing.T) {
	shm := `       key      shmid perms                  size  cpid  lpid nattch   uid   gid  cuid  cgid      atime      dtime      ctime                   rss                  swap
         0         12  1600                 4096  100   100      0 20001 20001 20001 20001          0          0 1700000000                     0                     0
 -12345678         13   600                 4096  100   100      1     0     0 20002 20002          0          0 1700000000                     0                     0
`
	objs, err := ParseSysVIPC("shm", []byte(shm))
	if err != nil || len(objs) != 2 {
		t.Fatalf("shm: %+v %v", objs, err)
	}
	if o := objs[1]; o.ID != 13 || o.Key != -12345678 || o.UID != 0 || o.CUID != 20002 || !o.Matches(20002) || o.Matches(20001) {
		t.Fatalf("shm object: %+v", o)
	}
	sem := `       key      semid perms      nsems   uid   gid  cuid  cgid      otime      ctime
         0          5   600          1 20003 20003 20003 20003          0 1700000000
`
	if objs, err := ParseSysVIPC("sem", []byte(sem)); err != nil || len(objs) != 1 || objs[0].ID != 5 || objs[0].Kind != "sem" {
		t.Fatalf("sem: %+v %v", objs, err)
	}
	msg := `       key      msqid perms      cbytes       qnum lspid lrpid   uid   gid  cuid  cgid      stime      rtime      ctime
         0          7   600           0          0     0     0  1000  1000  1000 20004          0          0 1700000000
`
	if objs, err := ParseSysVIPC("msg", []byte(msg)); err != nil || len(objs) != 1 || !objs[0].Matches(20004) {
		t.Fatalf("msg: %+v %v", objs, err)
	}
	header := strings.SplitN(sem, "\n", 2)[0] + "\n"
	if objs, err := ParseSysVIPC("sem", []byte(header)); err != nil || len(objs) != 0 {
		t.Fatalf("empty sem: %+v %v", objs, err)
	}
	for name, bad := range map[string]string{
		"no header":  "",
		"no uid col": "key semid perms\n0 1 600\n",
		"short line": header + "0 5 600\n",
		"bad number": header + "0 x 600 1 1 1 1 1 0 0\n",
	} {
		if _, err := ParseSysVIPC("sem", []byte(bad)); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}
