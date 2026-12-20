package service

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ReCasaOS/ReCasaOS-VulnScan/pkg/threat"
)

// rig is a box made of stand-ins: its containers, what Trivy says of each image, the apps an
// update is offered for, and what was published.
type rig struct {
	t          *testing.T
	mu         sync.Mutex
	containers []Container
	dockerErr  error
	reports    map[string]string // image id -> report, or "!words" for a failure
	scans      []string          // "id" or "id os"
	db         time.Time
	updates    map[string]bool
	updatesErr error
	busy       []bool // one answer per question, then not busy
	free       uint64
	published  []map[string]string
	events     []string // the name of each event published
	publishErr error
	failEvent  string // an event the bus refuses
	lists      *threat.Lists
	tmpErr     error
	tmp        string
	now        time.Time
	imageSize  int64 // what ImageSize says of any image, unless sizeErr
	sizeErr    error
	block      chan struct{} // when set, a scan waits for it
	entered    chan struct{} // when set, a scan says it began
	*Scanner
}

func (r *rig) Containers(context.Context) ([]Container, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	return r.containers, r.dockerErr
}
func (r *rig) RootDir(context.Context) (string, error) { return "/var/lib/docker", nil }
func (r *rig) ImageSize(context.Context, string) (int64, error) {
	return r.imageSize, r.sizeErr
}
func (r *rig) DBUpdatedAt() (time.Time, error) { return r.db, nil }

func (r *rig) Scan(ctx context.Context, image string, osOnly bool) ([]byte, error) {
	if r.entered != nil {
		r.entered <- struct{}{}
	}
	if r.block != nil {
		select {
		case <-r.block:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	call := image
	if osOnly {
		call += " os"
	}
	r.scans = append(r.scans, call)
	report, known := r.reports[call]
	if !known {
		report = r.reports[image]
	}
	if strings.HasPrefix(report, "!") {
		return nil, errors.New("trivy: exit status 1: " + report[1:])
	}

	return []byte(report), nil
}

func newRig(t *testing.T) *rig {
	t.Helper()
	r := &rig{t: t, reports: map[string]string{}, updates: map[string]bool{}, free: 1 << 40, imageSize: 1 << 30,
		db: time.Date(2026, 11, 23, 19, 0, 0, 0, time.UTC), now: time.Date(2026, 11, 24, 5, 30, 0, 0, time.UTC)}
	tmp := t.TempDir()
	r.tmp = tmp
	r.Scanner = &Scanner{
		Docker: r, Trivy: r, Dir: t.TempDir(),
		TmpDir: func(context.Context) (string, error) { return tmp, r.tmpErr },
		Busy: func(context.Context) (bool, error) {
			if len(r.busy) == 0 {
				return false, nil
			}
			answer := r.busy[0]
			r.busy = r.busy[1:]
			return answer, nil
		},
		Updates: func(context.Context) (map[string]bool, error) { return r.updates, r.updatesErr },
		Free:    func(string) (uint64, error) { return r.free, nil },
		Publish: func(name string, properties map[string]string) error {
			if name != EventFound && name != EventExploited {
				t.Errorf("published %q", name)
			}
			if r.publishErr != nil {
				return r.publishErr
			}
			if name == r.failEvent {
				return errors.New("the message bus refuses " + name)
			}
			r.published, r.events = append(r.published, properties), append(r.events, name)
			return nil
		},
		Threat:   func() *threat.Lists { return r.lists },
		Now:      func() time.Time { return r.now },
		BusyWait: time.Millisecond, BusyLimit: time.Second,
	}

	return r
}

func (r *rig) pass() {
	r.t.Helper()
	if err := r.Pass(context.Background()); err != nil {
		r.t.Fatal(err)
	}
}

// report is a Trivy report with one vulnerability per "SEVERITY id" given.
func report(findings ...string) string {
	var vulnerabilities []string
	for _, f := range findings {
		severity, id, _ := strings.Cut(f, " ")
		vulnerabilities = append(vulnerabilities, fmt.Sprintf(`{"VulnerabilityID":%q,"PkgName":"pkg","InstalledVersion":"1","FixedVersion":"2","Severity":%q}`, id, severity))
	}

	return `{"Results":[{"Vulnerabilities":[` + strings.Join(vulnerabilities, ",") + `]}]}`
}

func app(name, image string) Container {
	return Container{Name: name + "-1", ImageID: image, Project: name, ImageSize: 1 << 30}
}

func TestPassScansEachImageOnce(t *testing.T) {
	r := newRig(t)
	r.containers = []Container{app("a", "sha256:1"), app("a", "sha256:1"), app("b", "sha256:2")}
	r.reports["sha256:1"], r.reports["sha256:2"] = report("HIGH CVE-1"), report()
	r.pass()

	if !reflect.DeepEqual(r.scans, []string{"sha256:1", "sha256:2"}) {
		t.Fatalf("scans %v", r.scans)
	}
	state, images := r.Snapshot()
	if len(images) != 2 || len(state.Images["sha256:1"].Findings) != 1 || len(state.Images["sha256:2"].Findings) != 0 {
		t.Fatalf("%+v", state.Images)
	}
	if got := state.Images["sha256:1"]; !got.ScannedAt.Equal(r.now) || !got.DB.Equal(r.db) || got.Skipped != "" {
		t.Fatalf("%+v: want the time of the pass and the date of the database", got)
	}
	if !state.LastRun.Equal(r.now) || state.LastError != "" {
		t.Fatalf("last run %v, error %q", state.LastRun, state.LastError)
	}
	if kept := Load(r.Dir); !reflect.DeepEqual(kept.Images, state.Images) {
		t.Fatalf("what is on disk is not what is served: %+v", kept.Images)
	}
}

// A scan with a warm cache takes under a second and writes nothing (measured), and Trivy
// refreshes its database inside a scan: every pass scans every image.
func TestPassRescansEveryPass(t *testing.T) {
	r := newRig(t)
	r.containers = []Container{app("a", "sha256:1")}
	r.reports["sha256:1"] = report()
	r.pass()
	r.reports["sha256:1"] = report("HIGH CVE-NEW")
	r.pass()

	if state, _ := r.Snapshot(); len(r.scans) != 2 || len(state.Images["sha256:1"].Findings) != 1 {
		t.Fatalf("scans %v, %+v", r.scans, state.Images)
	}
}

func TestPassNotEnoughRoom(t *testing.T) {
	r := newRig(t)
	r.containers = []Container{app("a", "sha256:1")}
	r.free = 1<<30 + 1<<30 - 1 // the image and a GiB, less one byte
	r.pass()

	if state, _ := r.Snapshot(); len(r.scans) != 0 || state.Images["sha256:1"].Skipped != SkippedNoRoom {
		t.Fatalf("scans %v, %+v", r.scans, state.Images)
	}
}

// Only the first scan of an image copies it: one already scanned needs no room.
func TestPassRoomNotAskedForARescan(t *testing.T) {
	r := newRig(t)
	r.containers = []Container{app("a", "sha256:1")}
	r.reports["sha256:1"] = report()
	r.pass()
	r.free = 0
	r.pass()

	if state, _ := r.Snapshot(); len(r.scans) != 2 || state.Images["sha256:1"].Skipped != "" {
		t.Fatalf("scans %v, %+v", r.scans, state.Images)
	}
}

func TestPassScanFailureContinues(t *testing.T) {
	r := newRig(t)
	r.containers = []Container{app("a", "sha256:1"), app("b", "sha256:2")}
	r.reports["sha256:1"], r.reports["sha256:2"] = "!context deadline exceeded", report("HIGH CVE-1")
	r.pass()

	state, _ := r.Snapshot()
	if state.Images["sha256:1"].Skipped != SkippedFailed || len(state.Images["sha256:2"].Findings) != 1 {
		t.Fatalf("%+v", state.Images)
	}
	if !strings.Contains(state.LastError, "context deadline exceeded") {
		t.Fatalf("last error %q: want Trivy's words", state.LastError)
	}
}

func TestPassUnreadableReportIsAFailure(t *testing.T) {
	r := newRig(t)
	r.containers = []Container{app("a", "sha256:1")}
	r.reports["sha256:1"] = "{"
	r.pass()

	if state, _ := r.Snapshot(); state.Images["sha256:1"].Skipped != SkippedFailed {
		t.Fatalf("%+v", state.Images)
	}
}

// A box with no network cannot refresh the database and every scan fails: what the last
// good scan found stays, with its date.
func TestPassOfflineKeepsResults(t *testing.T) {
	r := newRig(t)
	r.containers = []Container{app("a", "sha256:1")}
	r.reports["sha256:1"] = report("CRITICAL CVE-1")
	r.pass()
	before, _ := r.Snapshot()

	r.now = r.now.Add(24 * time.Hour)
	r.reports["sha256:1"] = "!failed to download vulnerability DB"
	r.pass()

	state, _ := r.Snapshot()
	if !reflect.DeepEqual(state.Images, before.Images) {
		t.Fatalf("%+v\nwant what the last good scan found: %+v", state.Images, before.Images)
	}
	if !strings.Contains(state.LastError, "failed to download vulnerability DB") || !state.LastRun.Equal(r.now) {
		t.Fatalf("last error %q at %v", state.LastError, state.LastRun)
	}
}

func TestPassDockerDownKeepsState(t *testing.T) {
	r := newRig(t)
	r.containers = []Container{app("a", "sha256:1")}
	r.reports["sha256:1"] = report("CRITICAL CVE-1")
	r.updates["a"] = true
	r.pass()
	before, imagesBefore := r.Snapshot()

	r.dockerErr = errors.New("Cannot connect to the Docker daemon")
	r.pass()

	state, images := r.Snapshot()
	if !reflect.DeepEqual(state.Images, before.Images) || !reflect.DeepEqual(state.Told, before.Told) || !reflect.DeepEqual(images, imagesBefore) {
		t.Fatalf("%+v %+v", state, images)
	}
	if !strings.Contains(state.LastError, "Cannot connect") {
		t.Fatalf("last error %q", state.LastError)
	}
}

func TestPassSharedImageBothApps(t *testing.T) {
	r := newRig(t)
	r.containers = []Container{app("b", "sha256:1"), app("a", "sha256:1")}
	r.reports["sha256:1"] = report("CRITICAL CVE-1")
	r.updates["a"], r.updates["b"] = true, true
	r.pass()

	want := []map[string]string{{"apps": "a, b", "count": "2"}}
	if !reflect.DeepEqual(r.published, want) {
		t.Fatalf("published %v, want %v", r.published, want)
	}
}

func TestPassTellsOnce(t *testing.T) {
	r := newRig(t)
	r.containers = []Container{app("a", "sha256:1")}
	r.reports["sha256:1"] = report("CRITICAL CVE-1", "CRITICAL CVE-2")
	r.updates["a"] = true
	r.pass()
	r.pass()

	want := []map[string]string{{"apps": "a", "count": "2"}}
	if !reflect.DeepEqual(r.published, want) {
		t.Fatalf("published %v, want %v", r.published, want)
	}
}

func TestPassTellsNewCritical(t *testing.T) {
	r := newRig(t)
	r.containers = []Container{app("a", "sha256:1")}
	r.reports["sha256:1"] = report("CRITICAL CVE-1")
	r.updates["a"] = true
	r.pass()
	r.reports["sha256:1"] = report("CRITICAL CVE-1", "CRITICAL CVE-2")
	r.pass()

	if len(r.published) != 2 || r.published[1]["count"] != "1" {
		t.Fatalf("published %v", r.published)
	}
}

// What was told survives a restart of the service.
func TestPassToldIsKept(t *testing.T) {
	r := newRig(t)
	r.containers = []Container{app("a", "sha256:1")}
	r.reports["sha256:1"] = report("CRITICAL CVE-1")
	r.updates["a"] = true
	r.pass()

	again := newRig(t)
	again.Dir = r.Dir
	again.containers, again.reports, again.updates = r.containers, r.reports, r.updates
	again.pass()
	if len(again.published) != 0 {
		t.Fatalf("told again after a restart: %v", again.published)
	}
}

func TestPassHighOnlyTellsNothing(t *testing.T) {
	r := newRig(t)
	r.containers = []Container{app("a", "sha256:1")}
	r.reports["sha256:1"] = report("HIGH CVE-1")
	r.updates["a"] = true
	r.pass()

	if len(r.published) != 0 {
		t.Fatalf("published %v", r.published)
	}
}

func TestPassCriticalWithoutUpdateTellsNothing(t *testing.T) {
	r := newRig(t)
	r.containers = []Container{app("a", "sha256:1")}
	r.reports["sha256:1"] = report("CRITICAL CVE-1")
	r.pass()

	if state, _ := r.Snapshot(); len(r.published) != 0 || len(state.Told["a"]) != 0 {
		t.Fatalf("published %v, told %v", r.published, state.Told)
	}
}

func TestPassTellsWhenUpdateAppears(t *testing.T) {
	r := newRig(t)
	r.containers = []Container{app("a", "sha256:1")}
	r.reports["sha256:1"] = report("CRITICAL CVE-1")
	r.pass()
	r.updates["a"] = true
	r.pass()

	want := []map[string]string{{"apps": "a", "count": "1"}}
	if !reflect.DeepEqual(r.published, want) {
		t.Fatalf("published %v, want %v", r.published, want)
	}
}

func TestPassUpdatesUnknownTellsNothing(t *testing.T) {
	r := newRig(t)
	r.containers = []Container{app("a", "sha256:1")}
	r.reports["sha256:1"] = report("CRITICAL CVE-1")
	r.updates["a"], r.updatesErr = true, errors.New("app-management does not answer")
	r.pass()

	state, _ := r.Snapshot()
	if len(r.published) != 0 || len(state.Told) != 0 || state.LastError != "" {
		t.Fatalf("published %v, told %v, last error %q", r.published, state.Told, state.LastError)
	}
}

// A container made by hand has no update to offer: it is never announced.
func TestPassLooseContainerTellsNothing(t *testing.T) {
	r := newRig(t)
	r.containers = []Container{{Name: "byhand", ImageID: "sha256:1", ImageSize: 1}}
	r.reports["sha256:1"] = report("CRITICAL CVE-1")
	r.updates["byhand"] = true
	r.pass()

	if len(r.published) != 0 {
		t.Fatalf("published %v", r.published)
	}
}

func TestPassJavaFallback(t *testing.T) {
	r := newRig(t)
	r.containers = []Container{app("a", "sha256:1")}
	r.reports["sha256:1"] = "!Unable to initialize the Java DB: Java DB update failed"
	r.reports["sha256:1 os"] = report("HIGH CVE-1")
	r.pass()

	state, _ := r.Snapshot()
	got := state.Images["sha256:1"]
	if !reflect.DeepEqual(r.scans, []string{"sha256:1", "sha256:1 os"}) || !got.OSOnly || got.Skipped != "" || len(got.Findings) != 1 || state.LastError != "" {
		t.Fatalf("scans %v, %+v, last error %q", r.scans, got, state.LastError)
	}
}

func TestPassWaitsWhileBusy(t *testing.T) {
	r := newRig(t)
	r.containers = []Container{app("a", "sha256:1")}
	r.busy = []bool{true, true, false}
	r.pass()

	if len(r.busy) != 0 || len(r.scans) != 1 {
		t.Fatalf("%d answers left, scans %v", len(r.busy), r.scans)
	}
}

func TestPassGivesUpWhenBusyTooLong(t *testing.T) {
	r := newRig(t)
	r.containers = []Container{app("a", "sha256:1")}
	r.Busy = func(context.Context) (bool, error) { return true, nil }
	r.BusyLimit = 5 * time.Millisecond
	r.pass()

	if state, _ := r.Snapshot(); len(r.scans) != 0 || state.LastError != "the box stayed busy" {
		t.Fatalf("scans %v, last error %q", r.scans, state.LastError)
	}
}

func TestPassBusyUnknownScans(t *testing.T) {
	r := newRig(t)
	r.containers = []Container{app("a", "sha256:1")}
	r.Busy = func(context.Context) (bool, error) { return false, errors.New("app-management does not answer") }
	r.pass()

	if len(r.scans) != 1 {
		t.Fatalf("scans %v", r.scans)
	}
}

func TestPassAlreadyRunning(t *testing.T) {
	r := newRig(t)
	r.containers = []Container{app("a", "sha256:1")}
	r.block = make(chan struct{})
	done := make(chan error)
	go func() { done <- r.Pass(context.Background()) }()
	for !r.Running() {
		time.Sleep(time.Millisecond)
	}

	if err := r.Pass(context.Background()); !errors.Is(err, ErrRunning) {
		t.Fatalf("err %v, want ErrRunning", err)
	}
	close(r.block)
	if err := <-done; err != nil || r.Running() {
		t.Fatalf("err %v, running %v", err, r.Running())
	}
}

func TestPassForgetsRemovedApps(t *testing.T) {
	r := newRig(t)
	r.containers = []Container{app("a", "sha256:1"), app("b", "sha256:2")}
	r.reports["sha256:1"], r.reports["sha256:2"] = report("CRITICAL CVE-1"), report("CRITICAL CVE-2")
	r.updates["a"], r.updates["b"] = true, true
	r.pass()
	r.containers = r.containers[:1]
	r.pass()

	state, images := r.Snapshot()
	if _, kept := state.Images["sha256:2"]; kept || len(state.Told["b"]) != 0 || len(images) != 1 {
		t.Fatalf("%+v %+v", state, images)
	}
	if len(state.Told["a"]) != 1 {
		t.Fatalf("told %v: the app that stays keeps what it was told", state.Told)
	}
}

// What is served after a restart is what was served before it: the images are kept with
// their results, not learnt again at the next night.
func TestSnapshotAfterARestart(t *testing.T) {
	r := newRig(t)
	r.containers = []Container{app("a", "sha256:1")}
	r.reports["sha256:1"] = report("CRITICAL CVE-1")
	r.pass()
	_, before := r.Snapshot()

	again := newRig(t)
	again.Dir = r.Dir
	if _, images := again.Snapshot(); len(images) != 1 || !reflect.DeepEqual(images, before) {
		t.Fatalf("%+v, want %+v", images, before)
	}

	// and a first pass that finds Docker down leaves them
	again.dockerErr = errors.New("Cannot connect to the Docker daemon")
	again.pass()
	if state, images := again.Snapshot(); len(images) != 1 || len(state.Images["sha256:1"].Findings) != 1 {
		t.Fatalf("%+v %+v", state.Images, images)
	}
}

// A Trivy that was killed (a stop of the service, a power cut) leaves its copy of the image
// behind: the next pass starts from an empty folder.
func TestPassEmptiesTheTemporaryFolder(t *testing.T) {
	r := newRig(t)
	left := filepath.Join(r.tmp, "fanal-123", "layer.tar")
	if err := os.MkdirAll(filepath.Dir(left), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(left, []byte("3.5 GB of image"), 0o600); err != nil {
		t.Fatal(err)
	}
	r.pass()

	if entries, err := os.ReadDir(r.tmp); err != nil || len(entries) != 0 {
		t.Fatalf("%v, err %v: want the folder there and empty", entries, err)
	}
}

// No folder to work in (Docker does not say where its data is): nothing is scanned, and
// nothing is written anywhere else.
func TestPassWithoutAWorkFolder(t *testing.T) {
	r := newRig(t)
	r.containers = []Container{app("a", "sha256:1")}
	r.tmpErr = errors.New("docker does not say where its data is")
	r.pass()

	if state, _ := r.Snapshot(); len(r.scans) != 0 || state.LastError != "docker does not say where its data is" {
		t.Fatalf("scans %v, last error %q", r.scans, state.LastError)
	}
}

// The first scan of a box downloads the database too, 1.7 GB of it.
func TestPassRoomForTheDatabase(t *testing.T) {
	r := newRig(t)
	r.containers = []Container{app("a", "sha256:1")}
	r.free = 1<<30 + 1<<30 + 1<<30 // the image, the margin, and not the database
	r.db = time.Time{}
	r.pass()
	if state, _ := r.Snapshot(); len(r.scans) != 0 || state.Images["sha256:1"].Skipped != SkippedNoRoom {
		t.Fatalf("no database yet: scans %v, %+v", r.scans, state.Images)
	}

	r.db = time.Date(2026, 11, 23, 19, 0, 0, 0, time.UTC)
	r.pass()
	if len(r.scans) != 1 {
		t.Fatalf("the database is there: scans %v", r.scans)
	}
}

// An alert the bus did not take is not noted as told: the next pass tells it.
func TestPassToldOnlyOncePublished(t *testing.T) {
	r := newRig(t)
	r.containers = []Container{app("a", "sha256:1")}
	r.reports["sha256:1"] = report("CRITICAL CVE-1")
	r.updates["a"] = true
	r.publishErr = errors.New("the message bus does not answer")
	r.pass()
	if state, _ := r.Snapshot(); len(state.Told) != 0 {
		t.Fatalf("told %v although nothing was published", state.Told)
	}

	r.publishErr = nil
	r.pass()
	if want := []map[string]string{{"apps": "a", "count": "1"}}; !reflect.DeepEqual(r.published, want) {
		t.Fatalf("published %v, want %v", r.published, want)
	}
}

// The full scan of an image with JAR files fails after it copied the whole image: once the
// image is known for it, only its system packages are asked for.
func TestPassJavaImageIsNotTriedInFullAgain(t *testing.T) {
	r := newRig(t)
	r.containers = []Container{app("a", "sha256:1")}
	r.reports["sha256:1"] = "!Unable to initialize the Java DB: Java DB update failed"
	r.reports["sha256:1 os"] = report()
	r.pass()
	r.pass()

	if want := []string{"sha256:1", "sha256:1 os", "sha256:1 os"}; !reflect.DeepEqual(r.scans, want) {
		t.Fatalf("scans %v, want %v", r.scans, want)
	}
	if state, _ := r.Snapshot(); !state.Images["sha256:1"].OSOnly {
		t.Fatal("the image is no longer said to be scanned for its system packages only")
	}
}

// A pass and an on-demand scan share one Trivy: the second waits for the first, whatever
// the pass is in the middle of.
func TestTwoScansNeverOverlap(t *testing.T) {
	r := newRig(t)
	r.containers = []Container{app("a", "sha256:1")}
	r.reports["sha256:1"], r.reports["sha256:2"] = report(), report()
	r.block, r.entered = make(chan struct{}), make(chan struct{}, 2)
	passDone := make(chan error, 1)
	go func() { passDone <- r.Pass(context.Background()) }()
	<-r.entered

	scanDone := make(chan error, 1)
	go func() { _, err := r.scanOne(context.Background(), "sha256:2", false); scanDone <- err }()
	select {
	case <-r.entered:
		t.Fatal("a second Trivy began while the first still ran")
	case <-time.After(50 * time.Millisecond):
	}

	close(r.block)
	if err := <-passDone; err != nil {
		t.Fatal(err)
	}
	if err := <-scanDone; err != nil {
		t.Fatal(err)
	}
}

func TestWithTrivyGivesUpWithContext(t *testing.T) {
	r := newRig(t)
	holding, release := make(chan struct{}), make(chan struct{})
	go func() { _ = r.withTrivy(context.Background(), func() error { close(holding); <-release; return nil }) }()
	<-holding
	defer close(release)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	called := false
	err := r.withTrivy(ctx, func() error { called = true; return nil })
	if !errors.Is(err, context.Canceled) || called {
		t.Fatalf("err %v, called %v", err, called)
	}
}

// The pass empties the temporary folder, which holds the copy a running scan is making.
func TestPassDoesNotEmptyTmpDuringAScan(t *testing.T) {
	r := newRig(t)
	holding, release := make(chan struct{}), make(chan struct{})
	scanDone := make(chan error, 1)
	go func() {
		scanDone <- r.withTrivy(context.Background(), func() error { close(holding); <-release; return nil })
	}()
	<-holding
	copyOfImage := filepath.Join(r.tmp, "copy")
	if err := os.WriteFile(copyOfImage, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}

	passDone := make(chan error, 1)
	go func() { passDone <- r.Pass(context.Background()) }()
	time.Sleep(50 * time.Millisecond)
	if _, err := os.Stat(copyOfImage); err != nil {
		t.Fatalf("the pass emptied the folder under a running scan: %v", err)
	}

	close(release)
	if err := <-scanDone; err != nil {
		t.Fatal(err)
	}
	if err := <-passDone; err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(copyOfImage); !os.IsNotExist(err) {
		t.Fatalf("the pass left the old copy: %v", err)
	}
}

// A critical attackers exploit and one they do not are two alerts: the exploited one first.
func TestTellsExploitedAndFoundSeparately(t *testing.T) {
	r := newRig(t)
	r.containers = []Container{app("a", "sha256:1")}
	r.reports["sha256:1"] = report("CRITICAL CVE-2024-0001", "CRITICAL CVE-2024-0002")
	r.updates["a"] = true
	r.lists = kevLists([]string{"CVE-2024-0001"}, nil)
	r.pass()

	want := []map[string]string{{"apps": "a", "count": "1"}, {"apps": "a", "count": "1"}}
	if !reflect.DeepEqual(r.events, []string{EventExploited, EventFound}) || !reflect.DeepEqual(r.published, want) {
		t.Fatalf("events %v, published %v", r.events, r.published)
	}
}

// A critical told as found, that attackers start to exploit, is told once more: as exploited.
func TestCriticalToldThenExploitedIsToldOnceMore(t *testing.T) {
	r := newRig(t)
	r.containers = []Container{app("a", "sha256:1")}
	r.reports["sha256:1"] = report("CRITICAL CVE-2024-0001")
	r.updates["a"] = true
	r.lists = kevLists(nil, nil)
	r.pass()
	r.lists = kevLists([]string{"CVE-2024-0001"}, nil)
	r.pass()
	r.pass()

	if !reflect.DeepEqual(r.events, []string{EventFound, EventExploited}) || len(r.published) != 2 || r.published[1]["count"] != "1" {
		t.Fatalf("events %v, published %v", r.events, r.published)
	}
}

func TestHighEnteringKEVIsToldOnce(t *testing.T) {
	r := newRig(t)
	r.containers = []Container{app("a", "sha256:1")}
	r.reports["sha256:1"] = report("HIGH CVE-2024-0001")
	r.updates["a"] = true
	r.pass()
	r.lists = kevLists([]string{"CVE-2024-0001"}, nil)
	r.pass()
	r.pass()

	if want := []map[string]string{{"apps": "a", "count": "1"}}; !reflect.DeepEqual(r.events, []string{EventExploited}) || !reflect.DeepEqual(r.published, want) {
		t.Fatalf("events %v, published %v", r.events, r.published)
	}
}

func TestExploitedNotToldWithoutUpdate(t *testing.T) {
	r := newRig(t)
	r.containers = []Container{app("a", "sha256:1")}
	r.reports["sha256:1"] = report("HIGH CVE-2024-0001", "CRITICAL CVE-2024-0002")
	r.lists = kevLists([]string{"CVE-2024-0001", "CVE-2024-0002"}, nil)
	r.pass()

	if state, _ := r.Snapshot(); len(r.events) != 0 || len(state.ToldExploited) != 0 {
		t.Fatalf("events %v, told %v", r.events, state.ToldExploited)
	}
}

// Each alert is noted only once the bus took it: the one it refused is told at the next pass.
func TestFailedPublishIsToldAgain(t *testing.T) {
	r := newRig(t)
	r.containers = []Container{app("a", "sha256:1")}
	r.reports["sha256:1"] = report("CRITICAL CVE-2024-0001", "CRITICAL CVE-2024-0002")
	r.updates["a"] = true
	r.lists = kevLists([]string{"CVE-2024-0001"}, nil)
	r.failEvent = EventExploited
	r.pass()
	if state, _ := r.Snapshot(); len(state.ToldExploited) != 0 || len(state.Told["a"]) != 1 {
		t.Fatalf("told exploited %v, told %v", state.ToldExploited, state.Told)
	}

	r.failEvent = ""
	r.pass()
	r.pass()
	if !reflect.DeepEqual(r.events, []string{EventFound, EventExploited}) || r.published[1]["count"] != "1" {
		t.Fatalf("events %v, published %v", r.events, r.published)
	}
}

func TestPassForgetsExploitedOfRemovedApps(t *testing.T) {
	r := newRig(t)
	r.containers = []Container{app("a", "sha256:1"), app("b", "sha256:2")}
	r.reports["sha256:1"], r.reports["sha256:2"] = report("HIGH CVE-2024-0001"), report("HIGH CVE-2024-0001")
	r.updates["a"], r.updates["b"] = true, true
	r.lists = kevLists([]string{"CVE-2024-0001"}, nil)
	r.pass()
	r.containers = r.containers[:1]
	r.pass()

	if state, _ := r.Snapshot(); len(state.ToldExploited["b"]) != 0 || len(state.ToldExploited["a"]) != 1 {
		t.Fatalf("told exploited %v", state.ToldExploited)
	}
}

// A critical told as exploited is never told again as found: the owner was told the stronger
// thing, and the list going away (turned off, not loaded yet) changes nothing on the box.
func TestToldAsExploitedIsNotToldAgainWhenTheListGoes(t *testing.T) {
	r := newRig(t)
	r.containers = []Container{app("a", "sha256:1")}
	r.reports["sha256:1"] = report("CRITICAL CVE-2024-0001")
	r.updates["a"] = true
	r.lists = kevLists([]string{"CVE-2024-0001"}, nil)
	r.pass()
	r.lists = nil
	r.pass()

	if !reflect.DeepEqual(r.events, []string{EventExploited}) {
		t.Fatalf("events %v, published %v", r.events, r.published)
	}
}

// waitIdle waits for a pass started in the background to end.
func (r *rig) waitIdle() {
	r.t.Helper()
	for deadline := time.Now().Add(5 * time.Second); r.Running(); {
		if time.Now().After(deadline) {
			r.t.Fatal("the scan never ends")
		}
		time.Sleep(time.Millisecond)
	}
}

func TestStartAppScansItsImagesOnly(t *testing.T) {
	r := newRig(t)
	r.containers = []Container{app("a", "sha256:1"), app("b", "sha256:2"), app("b", "sha256:3")}
	r.reports["sha256:1"], r.reports["sha256:2"], r.reports["sha256:3"] = report(), report(), report()
	r.pass()
	night := r.now
	r.scans = nil
	r.now = night.Add(time.Hour)
	r.reports["sha256:2"] = report("HIGH CVE-NEW")

	if err := r.StartApp(context.Background(), "b"); err != nil {
		t.Fatal(err)
	}
	r.waitIdle()

	if !reflect.DeepEqual(r.scans, []string{"sha256:2", "sha256:3"}) {
		t.Fatalf("scans %v, want the images of b only", r.scans)
	}
	state, images := r.Snapshot()
	if len(images) != 3 || len(state.Images["sha256:2"].Findings) != 1 || !state.Images["sha256:2"].ScannedAt.Equal(r.now) {
		t.Fatalf("%+v", state.Images)
	}
	if !state.Images["sha256:1"].ScannedAt.Equal(night) {
		t.Fatalf("the image of a was touched: %+v", state.Images["sha256:1"])
	}
	if !state.LastRun.Equal(night) {
		t.Fatalf("last run %v: one app is not the box's last run", state.LastRun)
	}
	if kept := Load(r.Dir); !reflect.DeepEqual(kept.Images, state.Images) {
		t.Fatalf("what is on disk is not what is served: %+v", kept.Images)
	}
}

func TestStartAppLooseContainer(t *testing.T) {
	r := newRig(t)
	r.containers = []Container{app("a", "sha256:1"), {Name: "tool", ImageID: "sha256:2"}}
	r.pass()
	r.scans = nil

	if err := r.StartApp(context.Background(), "tool"); err != nil {
		t.Fatal(err)
	}
	r.waitIdle()
	if !reflect.DeepEqual(r.scans, []string{"sha256:2"}) {
		t.Fatalf("scans %v", r.scans)
	}
}

func TestStartAppUnknown(t *testing.T) {
	r := newRig(t)
	r.containers = []Container{app("a", "sha256:1")}
	r.pass()

	if err := r.StartApp(context.Background(), "nothing"); !errors.Is(err, ErrNoApp) {
		t.Fatalf("err %v, want ErrNoApp", err)
	}
	if r.Running() {
		t.Fatal("a pass started for an app that is not there")
	}
}

func TestStartAppWhileAPassRuns(t *testing.T) {
	r := newRig(t)
	r.containers = []Container{app("a", "sha256:1")}
	r.pass()
	r.block = make(chan struct{})
	if !r.Start(context.Background()) {
		t.Fatal("the pass is refused")
	}

	if err := r.StartApp(context.Background(), "a"); !errors.Is(err, ErrRunning) {
		t.Fatalf("err %v, want ErrRunning", err)
	}
	close(r.block)
	r.waitIdle()
}

// Other images than at the last full pass: Follow would scan them all, and a pass of one
// app that kept the containers listed now would hide that from it.
func TestStartAppScansAllWhenTheBoxChanged(t *testing.T) {
	r := newRig(t)
	r.containers = []Container{app("a", "sha256:1")}
	r.pass()
	r.scans = nil
	r.now = r.now.Add(time.Hour)
	r.containers = []Container{app("a", "sha256:1"), app("b", "sha256:2")}

	if err := r.StartApp(context.Background(), "a"); err != nil {
		t.Fatal(err)
	}
	r.waitIdle()

	if !reflect.DeepEqual(r.scans, []string{"sha256:1", "sha256:2"}) {
		t.Fatalf("scans %v, want every image", r.scans)
	}
	if state, images := r.Snapshot(); len(images) != 2 || !state.LastRun.Equal(r.now) {
		t.Fatalf("last run %v, %d images: want a full pass", state.LastRun, len(images))
	}
}

// How the containers name an image is no change of the box: the one app is still scanned alone,
// and the names are kept as they are now.
func TestStartAppKeepsToItsImagesWhenOnlyANameChanged(t *testing.T) {
	r := newRig(t)
	r.containers = []Container{app("a", "sha256:1"), app("b", "sha256:2")}
	r.pass()
	night := r.now
	r.scans = nil
	r.now = night.Add(time.Hour)
	named := app("b", "sha256:2")
	named.Service, named.ImageRef = "web", "nginx:1.27"
	r.containers = []Container{app("a", "sha256:1"), named}

	if err := r.StartApp(context.Background(), "a"); err != nil {
		t.Fatal(err)
	}
	r.waitIdle()

	if !reflect.DeepEqual(r.scans, []string{"sha256:1"}) {
		t.Fatalf("scans %v, want the image of a only", r.scans)
	}
	state, images := r.Snapshot()
	if !state.LastRun.Equal(night) {
		t.Fatalf("last run %v: a name is not a full pass", state.LastRun)
	}
	if got := Names("b", images)["sha256:2"]; !reflect.DeepEqual(got, []Name{{Ref: "nginx:1.27", Services: []string{"web"}}}) {
		t.Fatalf("the name of today is not kept: %+v", got)
	}
}

// One app scanned fine says nothing of why the last full pass stopped; one that fails says
// why it did.
func TestStartAppLastError(t *testing.T) {
	r := newRig(t)
	r.containers = []Container{app("a", "sha256:1"), app("b", "sha256:2")}
	r.reports["sha256:2"] = "!database download failed"
	r.pass()
	night, _ := r.Snapshot()
	if night.LastError == "" {
		t.Fatal("the full pass kept no error")
	}

	if err := r.StartApp(context.Background(), "a"); err != nil {
		t.Fatal(err)
	}
	r.waitIdle()
	if state, _ := r.Snapshot(); state.LastError != night.LastError {
		t.Fatalf("error %q, want the full pass's %q", state.LastError, night.LastError)
	}

	r.reports["sha256:1"] = "!no space left on device"
	if err := r.StartApp(context.Background(), "a"); err != nil {
		t.Fatal(err)
	}
	r.waitIdle()
	if state, _ := r.Snapshot(); !strings.Contains(state.LastError, "no space left") {
		t.Fatalf("error %q, want the failure of the app's scan", state.LastError)
	}
}

func onPodman(c Container) Container { c.Engine = EnginePodman; return c }

// While Podman does not answer, Docker's apps are still scanned, and Podman's keep their last
// results and what was told of them: nothing is forgotten, nothing told again. When it answers,
// its findings that did not change are not told again either.
func TestPassPodmanDownKeepsItsApps(t *testing.T) {
	r := newRig(t)
	docker, podman := app("a", "sha256:1"), onPodman(app("p", "sha256:2"))
	r.containers = []Container{docker, podman}
	r.reports["sha256:1"] = report("CRITICAL CVE-1")
	r.reports["sha256:2"] = report("CRITICAL CVE-2")
	r.updates["a"], r.updates["p"] = true, true
	r.pass()
	before, _ := r.Snapshot()
	if want := []map[string]string{{"apps": "a, p", "count": "2"}}; !reflect.DeepEqual(r.published, want) {
		t.Fatalf("published %v, want %v", r.published, want)
	}

	// Podman down; Docker's app has a new vulnerability
	r.containers, r.dockerErr = []Container{docker}, fmt.Errorf("%w (connection refused)", ErrPodmanDown)
	r.reports["sha256:1"] = report("CRITICAL CVE-1", "CRITICAL CVE-3")
	r.scans = nil
	if _, changed := r.appsChanged(context.Background()); changed {
		t.Error("Podman down is taken for its apps removed")
	}
	r.now = r.now.Add(24 * time.Hour)
	r.pass()

	state, images := r.Snapshot()
	if !reflect.DeepEqual(r.scans, []string{"sha256:1"}) {
		t.Errorf("scanned %v, want Docker's image alone", r.scans)
	}
	if !reflect.DeepEqual(state.Images["sha256:2"], before.Images["sha256:2"]) || !reflect.DeepEqual(state.Told["p"], before.Told["p"]) {
		t.Errorf("Podman's app lost its results: %+v, told %v", state.Images["sha256:2"], state.Told["p"])
	}
	if len(images) != 2 || images[1].ID != "sha256:2" || images[1].Engine != EnginePodman {
		t.Errorf("inventory %+v: want Podman's image kept", images)
	}
	if !strings.Contains(state.LastError, "podman does not answer") {
		t.Errorf("last error %q: want Podman's apps said not refreshed", state.LastError)
	}
	if want := []map[string]string{{"apps": "a, p", "count": "2"}, {"apps": "a", "count": "1"}}; !reflect.DeepEqual(r.published, want) {
		t.Fatalf("published %v, want %v", r.published, want)
	}

	// kept on disk too: a restart while Podman is down keeps them as well
	if kept := Load(r.Dir); len(kept.Inventory) != 2 || kept.Inventory[1].Engine != EnginePodman {
		t.Errorf("kept inventory %+v", kept.Inventory)
	}

	// Podman back, its app unchanged
	r.containers, r.dockerErr = []Container{docker, podman}, nil
	r.scans = nil
	r.pass()
	state, _ = r.Snapshot()
	if !reflect.DeepEqual(r.scans, []string{"sha256:1", "sha256:2"}) {
		t.Errorf("scanned %v, want both", r.scans)
	}
	if len(r.published) != 2 {
		t.Errorf("published %v: Podman's unchanged findings told again", r.published)
	}
	if state.LastError != "" {
		t.Errorf("last error %q once Podman answers", state.LastError)
	}

	// an app Podman says is gone is forgotten
	r.containers = []Container{docker}
	r.pass()
	if state, _ = r.Snapshot(); len(state.Told["p"]) != 0 || len(state.Images) != 1 {
		t.Errorf("Podman's removed app is kept: %+v", state)
	}
}
