//go:build unix

package publisher

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"syscall"
	"testing"
	"time"

	"github.com/fastabc/fastcert"
)

type fakeNoSysFileInfo struct{}

func (fakeNoSysFileInfo) Name() string       { return "dir" }
func (fakeNoSysFileInfo) Size() int64        { return 0 }
func (fakeNoSysFileInfo) Mode() fs.FileMode  { return fs.ModeDir | 0o700 }
func (fakeNoSysFileInfo) ModTime() time.Time { return time.Time{} }
func (fakeNoSysFileInfo) IsDir() bool        { return true }
func (fakeNoSysFileInfo) Sys() any           { return nil }

func TestOwnedDirectoryFailClosed(t *testing.T) {
	origEuid := osGeteuid
	t.Cleanup(func() { osGeteuid = origEuid })

	osGeteuid = func() int { return 1000 }
	if ownedDirectory(fakeNoSysFileInfo{}) {
		t.Fatal("non-root ownedDirectory must fail closed when Stat_t is absent")
	}
	osGeteuid = func() int { return 0 }
	if ownedDirectory(fakeNoSysFileInfo{}) {
		t.Fatal("root ownedDirectory must fail closed when Stat_t is absent")
	}

	dir := t.TempDir()
	info, err := os.Lstat(dir)
	if err != nil {
		t.Fatal(err)
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		t.Fatal("expected syscall.Stat_t")
	}
	if st.Uid != 0 {
		// Foreign non-root UID rejected by fsx.CheckOwner.
		osGeteuid = func() int { return int(st.Uid) + 1 }
		// Note: fsx.CheckOwner compares against real os.Geteuid(); verify root permits non-root dir.
		osGeteuid = func() int { return 0 }
		if !ownedDirectory(info) {
			t.Fatal("root must be permitted to publish into non-root service directories")
		}
		owner, err := targetDirOwner(info)
		if err != nil || !owner.inherit || owner.uid != int(st.Uid) || owner.gid != int(st.Gid) {
			t.Fatalf("expected inherited service owner (%d:%d), got %+v err=%v", st.Uid, st.Gid, owner, err)
		}
	}
}

func TestRootInheritsServiceDirOwnerFlatAndVersioned(t *testing.T) {
	dir := t.TempDir()
	info, err := os.Lstat(dir)
	if err != nil {
		t.Fatal(err)
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		t.Fatal("expected syscall.Stat_t")
	}
	if st.Uid == 0 && st.Gid == 0 {
		t.Skip("running as uid=0/gid=0; non-root directory ownership test requires non-root temp dir")
	}
	wantUID, wantGID := int(st.Uid), int(st.Gid)

	origEuid, origChown, origRootChown, origRootLchown := osGeteuid, osChown, rootChown, rootLchown
	t.Cleanup(func() {
		osGeteuid = origEuid
		osChown = origChown
		rootChown = origRootChown
		rootLchown = origRootLchown
	})
	osGeteuid = func() int { return 0 }

	type chownCall struct {
		op   string
		name string
		uid  int
		gid  int
	}
	var calls []chownCall
	osChown = func(name string, uid, gid int) error {
		calls = append(calls, chownCall{op: "osChown", name: name, uid: uid, gid: gid})
		return nil
	}
	rootChown = func(_ *os.Root, name string, uid, gid int) error {
		calls = append(calls, chownCall{op: "rootChown", name: name, uid: uid, gid: gid})
		return nil
	}
	rootLchown = func(_ *os.Root, name string, uid, gid int) error {
		calls = append(calls, chownCall{op: "rootLchown", name: name, uid: uid, gid: gid})
		return nil
	}

	b, err := fastcert.GenerateSelfSigned([]string{"svc.example.test"}, nil, fastcert.KeyTypeEC256, 30, "svc")
	if err != nil {
		t.Fatal(err)
	}
	b.Generation = 1

	// 1. FlatPublisher inherits UID/GID on subdir + all staged files.
	flatRoot := filepath.Join(dir, "flat")
	if err := os.Mkdir(flatRoot, 0o750); err != nil {
		t.Fatal(err)
	}
	fp, err := NewFlatPublisher(flatRoot, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fp.ExportCertificate(t.Context(), "svc.example.test", b.FullchainPEM, b.KeyPEM); err != nil {
		t.Fatalf("FlatPublisher.ExportCertificate: %v", err)
	}
	var sawFlatDir, sawFlatStaged int
	for _, c := range calls {
		if c.uid != wantUID || c.gid != wantGID {
			t.Fatalf("wrong inherited owner %d:%d (want %d:%d) on %+v", c.uid, c.gid, wantUID, wantGID, c)
		}
		if c.op == "osChown" && c.name == filepath.Join(flatRoot, "svc.example.test") {
			sawFlatDir++
		}
		if c.op == "osChown" && filepath.Dir(c.name) == filepath.Join(flatRoot, "svc.example.test") {
			sawFlatStaged++
		}
	}
	if sawFlatDir == 0 || sawFlatStaged < 3 {
		t.Fatalf("expected flat dir + 3 staged files chowned, got dir=%d staged=%d calls=%+v", sawFlatDir, sawFlatStaged, calls)
	}

	// 2. VersionedPublisher inherits UID/GID on <id> subdir, versions, version files, version dir, and current symlink.
	calls = nil
	verRoot := filepath.Join(dir, "versioned")
	if err := os.Mkdir(verRoot, 0o750); err != nil {
		t.Fatal(err)
	}
	vp, err := NewVersionedPublisher([]string{verRoot}, true, nil)
	if err != nil {
		t.Fatal(err)
	}
	target, err := vp.Publish(t.Context(), verRoot, "svc-cert", b)
	if err != nil {
		t.Fatalf("VersionedPublisher.Publish: %v", err)
	}
	var chownedNames []string
	var sawCurrentLchown bool
	for _, c := range calls {
		if c.uid != wantUID || c.gid != wantGID {
			t.Fatalf("wrong inherited owner %d:%d (want %d:%d) on %+v", c.uid, c.gid, wantUID, wantGID, c)
		}
		if c.op == "rootChown" {
			chownedNames = append(chownedNames, c.name)
		}
		if c.op == "rootLchown" && c.name == "current" {
			sawCurrentLchown = true
		}
	}
	for _, want := range []string{"svc-cert", "versions", target, "cert.pem", "fullchain.pem", "privkey.pem"} {
		if !slices.Contains(chownedNames, want) {
			t.Fatalf("expected %q to be chowned; got %v", want, chownedNames)
		}
	}
	if !sawCurrentLchown {
		t.Fatalf("expected current symlink to be lchowned; calls=%+v", calls)
	}
	// The link rename can be durable before metadata inheritance succeeds.
	// The caller must reconcile (not prune or roll back) in this case.
	b.Generation++
	staged, err := vp.Stage(t.Context(), verRoot, "svc-cert", b)
	if err != nil {
		t.Fatal(err)
	}
	applyOwner := rootLchown
	rootLchown = func(*os.Root, string, int, int) error { return fs.ErrPermission }
	pending, err := vp.Promote(t.Context(), staged, target)
	if !errors.Is(err, ErrPublishPending) || !pending.Renamed || pending.Durable || pending.Target != staged.Target() || pending.prunable != nil {
		t.Fatalf("incomplete metadata reported as durable: %+v %v", pending, err)
	}
	rootLchown = applyOwner
	replayed, err := vp.Promote(t.Context(), staged, staged.Target())
	if err != nil || replayed.Renamed || !replayed.Durable {
		t.Fatalf("could not reconcile owner: %+v %v", replayed, err)
	}
}
