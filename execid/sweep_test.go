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
	for _, bad := range []string{"", "1 2 3", "22 1 0:21 / / rw shared:1 overlay overlay rw"} {
		if _, err := ParseMountInfo([]byte(bad)); err == nil {
			t.Errorf("malformed mountinfo %q accepted", bad)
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
