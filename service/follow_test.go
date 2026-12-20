package service

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// follow runs Follow on the rig, with a stream of Docker events the test feeds: each value
// sent on the returned channel is one container made.
func (r *rig) follow(t *testing.T) (made chan<- struct{}, stop func()) {
	t.Helper()
	events := make(chan struct{})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		r.Follow(ctx, func(ctx context.Context, on func()) error {
			for {
				select {
				case <-ctx.Done():
					return ctx.Err()
				case <-events:
					on()
				}
			}
		})
	}()

	return events, func() { cancel(); <-done }
}

func (r *rig) setContainers(containers ...Container) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.containers = containers
}

func (r *rig) scanned() []string {
	r.mu.Lock()
	defer r.mu.Unlock()

	return append([]string(nil), r.scans...)
}

// waitScans waits for the rig to have scanned n times and for the pass to be over.
func (r *rig) waitScans(t *testing.T, n int) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); len(r.scanned()) < n || r.Running(); {
		if time.Now().After(deadline) {
			t.Fatalf("scans %v: want %d", r.scanned(), n)
		}
		time.Sleep(2 * time.Millisecond)
	}
}

// An app that was just updated runs a new image: the red badge must not wait for the night.
func TestFollowScansWhenAnAppRunsANewImage(t *testing.T) {
	r := newRig(t)
	r.setContainers(app("a", "sha256:1"))
	r.reports["sha256:1"], r.reports["sha256:2"] = report("CRITICAL CVE-1"), report()
	r.pass()
	made, stop := r.follow(t)
	defer stop()

	r.setContainers(app("a", "sha256:2"))
	made <- struct{}{}
	r.waitScans(t, 2)

	state, _ := r.Snapshot()
	if _, kept := state.Images["sha256:1"]; kept {
		t.Error("the image the app left is still in the results")
	}
	if _, there := state.Images["sha256:2"]; !there {
		t.Errorf("the new image is not in the results: %v", state.Images)
	}
}

// An app that was removed makes no container: it is the end of its containers that tells.
func TestFollowForgetsAnAppThatWasRemoved(t *testing.T) {
	r := newRig(t)
	r.setContainers(app("a", "sha256:1"), app("b", "sha256:2"))
	r.reports["sha256:1"], r.reports["sha256:2"] = report(), report()
	r.pass()
	made, stop := r.follow(t)
	defer stop()

	r.setContainers(app("a", "sha256:1"))
	made <- struct{}{}
	r.waitScans(t, 3)

	if state, _ := r.Snapshot(); len(state.Inventory) != 1 || len(state.Images) != 1 {
		t.Fatalf("inventory %+v, results %v: want what the app left only", state.Inventory, state.Images)
	}
}

// A container made again from the same image (a restart of the app, a change of its
// settings) and a container made by hand change nothing an app runs: no pass.
func TestFollowLeavesAloneWhatDidNotChange(t *testing.T) {
	r := newRig(t)
	r.setContainers(app("a", "sha256:1"))
	r.reports["sha256:1"] = report()
	r.pass()
	made, stop := r.follow(t)

	defer stop()
	r.reports["sha256:2"], r.reports["sha256:9"] = report(), report()

	made <- struct{}{}
	time.Sleep(30 * time.Millisecond)
	r.setContainers(app("a", "sha256:1"), Container{Name: "byhand", ImageID: "sha256:9", ImageSize: 10})
	made <- struct{}{}
	time.Sleep(30 * time.Millisecond)
	if scans := r.scanned(); len(scans) != 1 {
		t.Fatalf("scans %v: want the one of the pass by hand", scans)
	}

	// the stand-in still follows: a new image of the app is scanned
	r.setContainers(app("a", "sha256:2"), Container{Name: "byhand", ImageID: "sha256:9", ImageSize: 10})
	made <- struct{}{}
	r.waitScans(t, 3)
}

// A pass that runs may have listed the containers before the update made the new one: the
// change is not lost, it is scanned once that pass is over.
func TestFollowScansAChangeMadeDuringAPass(t *testing.T) {
	r := newRig(t)
	followRetry = 5 * time.Millisecond
	t.Cleanup(func() { followRetry = 10 * time.Second })
	r.setContainers(app("a", "sha256:1"))
	r.reports["sha256:1"], r.reports["sha256:2"] = report(), report()
	r.block, r.entered = make(chan struct{}), make(chan struct{}, 10)
	if !r.Start(context.Background()) {
		t.Fatal("the pass did not start")
	}
	<-r.entered // the pass has listed the containers and waits in its scan
	made, stop := r.follow(t)
	defer stop()

	r.setContainers(app("a", "sha256:2"))
	made <- struct{}{}
	time.Sleep(20 * time.Millisecond) // Follow finds the pass running
	close(r.block)
	r.waitScans(t, 2)

	if state, _ := r.Snapshot(); len(state.Inventory) != 1 || state.Inventory[0].ID != "sha256:2" {
		t.Fatalf("inventory %+v: want the new image", state.Inventory)
	}
}

// waitUses waits for the one image of the inventory to be named so, and for no pass to run.
func (r *rig) waitUses(t *testing.T, want []Use) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(2 * time.Millisecond) {
		_, images := r.Snapshot()
		if len(images) == 1 && reflect.DeepEqual(images[0].Uses, want) && !r.Running() {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("inventory %+v: want the uses %+v", images, want)
		}
	}
}

// How the containers name an image is no change of what the apps run: it is taken without a
// scan, as soon as the module starts, whose kept inventory may come from a version that knew
// no names. The inventory stays the last pass's in all else.
func TestFollowTakesTheNamesWithoutAScan(t *testing.T) {
	r := newRig(t)
	r.setContainers(app("a", "sha256:1"))
	r.reports["sha256:1"] = report()
	r.pass()
	night := r.now
	r.now = night.Add(time.Hour)
	named := app("a", "sha256:1")
	named.Service, named.ImageRef = "web", "nginx:1.27"
	// a job made by hand on the same image since the pass is not of its inventory
	r.setContainers(named, Container{Name: "job", ImageID: "sha256:1", ImageRef: "nginx:latest", ImageSize: 1 << 30})
	_, stop := r.follow(t)
	defer stop()

	want := []Use{{Owner: "a", Service: "web", Ref: "nginx:1.27"}}
	r.waitUses(t, want)
	state, images := r.Snapshot()
	if scans := r.scanned(); len(scans) != 1 || !state.LastRun.Equal(night) || len(images[0].Loose) != 0 {
		t.Fatalf("scans %v, last run %v, inventory %+v: want the names only", scans, state.LastRun, images)
	}
	if kept := Load(r.Dir).Inventory; len(kept) != 1 || !reflect.DeepEqual(kept[0].Uses, want) {
		t.Fatalf("kept %+v: the names are lost with a restart", kept)
	}

	// a container made from an id has no name left to say
	r.setContainers(app("a", "sha256:1"))
	if !r.rename(GroupImages([]Container{app("a", "sha256:1")})) {
		t.Fatal("no pass runs")
	}
	if _, images := r.Snapshot(); len(images[0].Uses) != 0 {
		t.Fatalf("uses %+v", images[0].Uses)
	}
}

// A look that finds the names it knows writes nothing, and holds nothing up while a pass
// runs. A job made by hand that comes and goes on an image of the box keeps the name the
// pass knew it by: neither its end nor its return is a write.
func TestRenameWritesOnlyWhatChanged(t *testing.T) {
	r := newRig(t)
	web := app("a", "sha256:1")
	web.Service, web.ImageRef = "web", "nginx:1.27"
	// named to come before the app: the names are kept in order
	job := Container{Name: "0job", ImageID: "sha256:1", ImageRef: "nginx:latest", ImageSize: 1 << 30}
	r.setContainers(web, job)
	r.reports["sha256:1"] = report()
	r.pass()
	_, pass := r.Snapshot()
	file := filepath.Join(r.Dir, stateFile)
	if err := os.Remove(file); err != nil {
		t.Fatal(err)
	}

	for _, listed := range [][]Container{{web, job}, {web}, {web, job}} {
		if !r.rename(GroupImages(listed)) {
			t.Fatalf("%+v: no pass runs", listed)
		}
		if _, err := os.Stat(file); !os.IsNotExist(err) {
			t.Fatalf("%+v: the state was written for names it had (%v)", listed, err)
		}
		if _, images := r.Snapshot(); !reflect.DeepEqual(images, pass) {
			t.Fatalf("%+v: inventory %+v, want that of the pass %+v", listed, images, pass)
		}
	}

	// the job made again under another name for the image is a change
	job.ImageRef = "nginx:stable"
	if !r.rename(GroupImages([]Container{web, job})) {
		t.Fatal("no pass runs")
	}
	want := []Use{{Owner: "0job", Ref: "nginx:stable"}, {Owner: "a", Service: "web", Ref: "nginx:1.27"}}
	if kept := Load(r.Dir).Inventory; len(kept) != 1 || !reflect.DeepEqual(kept[0].Uses, want) {
		t.Fatalf("kept %+v, want the uses %+v", kept, want)
	}
	// gone, it keeps that name; there and made from an id, or its tag moved since, it has none
	job.ImageRef = ""
	for _, step := range []struct {
		listed []Container
		want   []Use
	}{{[]Container{web}, want}, {[]Container{web, job}, want[1:]}} {
		if !r.rename(GroupImages(step.listed)) {
			t.Fatal("no pass runs")
		}
		if _, images := r.Snapshot(); !reflect.DeepEqual(images[0].Uses, step.want) {
			t.Fatalf("%+v: uses %+v, want %+v", step.listed, images[0].Uses, step.want)
		}
	}
	job.ImageRef = "nginx:stable"
	r.rename(GroupImages([]Container{web, job}))

	// while a pass runs, names that did not change are no reason to look again
	r.block, r.entered = make(chan struct{}), make(chan struct{}, 10)
	if !r.Start(context.Background()) {
		t.Fatal("the pass did not start")
	}
	<-r.entered
	if !r.rename(GroupImages([]Container{web, job})) {
		t.Fatal("the same names are to be taken again after the pass")
	}
	close(r.block)
	r.waitScans(t, 2)
}

// A pass that runs ends by writing the inventory it listed at its start: names that changed
// meanwhile are not written under it, they are taken once it is over, and it loses nothing.
func TestFollowTakesTheNamesOnceThePassIsOver(t *testing.T) {
	r := newRig(t)
	followRetry = 5 * time.Millisecond
	t.Cleanup(func() { followRetry = 10 * time.Second })
	r.setContainers(app("a", "sha256:1"))
	r.reports["sha256:1"] = report("HIGH CVE-1")
	r.pass()
	r.block, r.entered = make(chan struct{}), make(chan struct{}, 10)
	if !r.Start(context.Background()) {
		t.Fatal("the pass did not start")
	}
	<-r.entered // the pass has listed the containers and waits in its scan

	named := app("a", "sha256:1")
	named.Service, named.ImageRef = "web", "nginx:1.27"
	r.setContainers(named)
	if r.rename(GroupImages([]Container{named})) {
		t.Fatal("names taken while a pass runs")
	}
	if _, images := r.Snapshot(); len(images[0].Uses) != 0 {
		t.Fatalf("uses %+v written under a pass", images[0].Uses)
	}
	_, stop := r.follow(t)
	defer stop()
	time.Sleep(20 * time.Millisecond) // Follow finds the pass running
	close(r.block)

	r.waitUses(t, []Use{{Owner: "a", Service: "web", Ref: "nginx:1.27"}})
	if state, _ := r.Snapshot(); len(state.Images["sha256:1"].Findings) != 1 || len(r.scanned()) != 2 {
		t.Fatalf("results %+v, scans %v: want those of the pass, and no other scan", state.Images, r.scanned())
	}
}

// Docker restarts during the box's own update: the stream is asked again, and what changed
// meanwhile is found without an event.
func TestFollowAsksTheStreamAgainAndChecks(t *testing.T) {
	r := newRig(t)
	followRetry = 5 * time.Millisecond
	t.Cleanup(func() { followRetry = 10 * time.Second })
	r.setContainers(app("a", "sha256:1"))
	r.reports["sha256:1"], r.reports["sha256:2"] = report(), report()
	r.pass()
	r.setContainers(app("a", "sha256:2"))

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	asked := make(chan struct{}, 100)
	go func() {
		defer close(done)
		r.Follow(ctx, func(context.Context, func()) error {
			asked <- struct{}{}
			return errors.New("docker is gone")
		})
	}()
	<-asked
	<-asked
	r.waitScans(t, 2)
	cancel()
	<-done
}

func TestDockerChangesTellsEachContainerMadeOrRemoved(t *testing.T) {
	var query string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		query = r.URL.Path + "?" + r.URL.Query().Get("filters")
		w.Write([]byte(`{"Type":"container","Action":"create"}` + "\n" + `{"Type":"container","Action":"destroy"}` + "\n"))
	}))
	defer server.Close()
	docker := NewDockerSocket("unused")
	docker.base, docker.stream = server.URL, server.Client()

	count := 0
	if err := docker.Changes(context.Background(), func() { count++ }); err == nil {
		t.Error("a stream that ended is an error: the caller asks again")
	}
	if count != 2 {
		t.Errorf("told %d times, want 2", count)
	}
	if want := `/events?{"type":["container"],"event":["create","destroy"]}`; query != want {
		t.Errorf("asked %s, want %s", query, want)
	}
}

// eventsStub is an engine's stream of events: it notes each question, sends event, and stays
// open until the question is dropped, unless down, when it fails at once.
type eventsStub struct {
	mu      sync.Mutex
	queries []string
	asked   chan struct{}
	down    bool
	event   string
}

func newEventsStub(t *testing.T, event string, podman bool) (*eventsStub, *DockerSocket) {
	stub := &eventsStub{asked: make(chan struct{}, 100), event: event}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		stub.mu.Lock()
		stub.queries = append(stub.queries, r.URL.Query().Get("filters"))
		down := stub.down
		stub.mu.Unlock()
		stub.asked <- struct{}{}
		if down {
			http.Error(w, "down", http.StatusInternalServerError)
			return
		}
		w.Write([]byte(`{"Type":"container","Action":"` + stub.event + `"}` + "\n"))
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	}))
	t.Cleanup(server.Close)
	socket := NewDockerSocket("unused")
	socket.base, socket.stream, socket.podman = server.URL, server.Client(), podman

	return stub, socket
}

func (s *eventsStub) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.queries)
}

func waitAsked(t *testing.T, stub *eventsStub) {
	t.Helper()
	select {
	case <-stub.asked:
	case <-time.After(5 * time.Second):
		t.Fatal("the stream is not asked")
	}
}

func shortRetries(t *testing.T) {
	followRetry, podmanRetryMax = 5*time.Millisecond, 20*time.Millisecond
	t.Cleanup(func() { followRetry, podmanRetryMax = 10*time.Second, 5*time.Minute })
}

// Both engines' streams are read, each with its own name for a removed container (Podman's
// compatible API says "remove"); the end of Docker's is the end of Changes.
func TestEnginesChangesFollowBoth(t *testing.T) {
	docker, dockerSocket := newEventsStub(t, "destroy", false)
	podman, podmanSocket := newEventsStub(t, "remove", true)
	var told atomic.Int32
	ctx, cancel := context.WithCancel(context.Background())
	ended := make(chan error)
	engines := Engines{DockerSocket: dockerSocket, Podman: podmanSocket, Here: func() bool { return true }}
	go func() { ended <- engines.Changes(ctx, func() { told.Add(1) }) }()
	waitAsked(t, docker)
	waitAsked(t, podman)
	cancel()
	if err := <-ended; err == nil {
		t.Error("a stream that ended is an error: the caller asks again")
	}
	if told.Load() < 1 {
		t.Error("nothing told")
	}
	if want := `{"type":["container"],"event":["create","remove"]}`; podman.queries[0] != want {
		t.Errorf("Podman asked %s, want %s", podman.queries[0], want)
	}
	if want := `{"type":["container"],"event":["create","destroy"]}`; docker.queries[0] != want {
		t.Errorf("Docker asked %s, want %s", docker.queries[0], want)
	}
}

// A Podman down is asked again on its own, less and less often: Docker's stream stays open.
func TestEnginesChangesPodmanDownKeepsDocker(t *testing.T) {
	shortRetries(t)
	docker, dockerSocket := newEventsStub(t, "destroy", false)
	podman, podmanSocket := newEventsStub(t, "remove", true)
	podman.down = true
	ctx, cancel := context.WithCancel(context.Background())
	ended := make(chan error)
	engines := Engines{DockerSocket: dockerSocket, Podman: podmanSocket, Here: func() bool { return true }}
	go func() { ended <- engines.Changes(ctx, func() {}) }()
	for range 4 {
		waitAsked(t, podman)
	}
	select {
	case err := <-ended:
		t.Fatalf("Changes ended with Podman's stream: %v", err)
	default:
	}
	if n := docker.count(); n != 1 {
		t.Errorf("Docker's stream asked %d times, want once", n)
	}
	cancel()
	<-ended
}

// A Podman installed while the service runs is followed without waiting for Docker's stream to end.
func TestEnginesChangesPodmanInstalledLater(t *testing.T) {
	shortRetries(t)
	_, dockerSocket := newEventsStub(t, "destroy", false)
	podman, podmanSocket := newEventsStub(t, "remove", true)
	var here atomic.Bool
	ctx, cancel := context.WithCancel(context.Background())
	ended := make(chan error)
	engines := Engines{DockerSocket: dockerSocket, Podman: podmanSocket, Here: here.Load}
	go func() { ended <- engines.Changes(ctx, func() {}) }()
	time.Sleep(20 * time.Millisecond)
	if podman.count() != 0 {
		t.Fatal("Podman asked before it is on the box")
	}
	here.Store(true)
	waitAsked(t, podman)
	cancel()
	<-ended
}
