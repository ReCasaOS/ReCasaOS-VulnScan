package service

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestGroupImagesSharedImage(t *testing.T) {
	images := GroupImages([]Container{
		{Name: "b-1", ImageID: "sha256:1", Project: "b", ImageSize: 10},
		{Name: "a-1", ImageID: "sha256:1", Project: "a", ImageSize: 10},
		{Name: "a-2", ImageID: "sha256:1", Project: "a", ImageSize: 10},
	})
	want := []Image{{ID: "sha256:1", Size: 10, Apps: []string{"a", "b"}}}
	if !reflect.DeepEqual(images, want) {
		t.Fatalf("%+v, want %+v", images, want)
	}
}

func TestGroupImagesLoose(t *testing.T) {
	images := GroupImages([]Container{{Name: "byhand", ImageID: "sha256:1", ImageSize: 10}})
	want := []Image{{ID: "sha256:1", Size: 10, Loose: []string{"byhand"}}}
	if !reflect.DeepEqual(images, want) {
		t.Fatalf("%+v, want %+v", images, want)
	}
}

func TestGroupImagesTwoServices(t *testing.T) {
	images := GroupImages([]Container{
		{Name: "app-web", ImageID: "sha256:2", Project: "app", ImageSize: 20},
		{Name: "app-db", ImageID: "sha256:1", Project: "app", ImageSize: 10},
	})
	want := []Image{{ID: "sha256:1", Size: 10, Apps: []string{"app"}}, {ID: "sha256:2", Size: 20, Apps: []string{"app"}}}
	if !reflect.DeepEqual(images, want) {
		t.Fatalf("%+v, want %+v", images, want)
	}
}

// The services of an app that run an image, and the image as they name it, are kept by
// image: the containers that say neither add nothing to its apps.
func TestGroupImagesKeepsHowContainersNameTheImage(t *testing.T) {
	images := GroupImages([]Container{
		{Name: "app-web-2", ImageID: "sha256:1", Project: "app", Service: "web", ImageRef: "nginx:1.27"},
		{Name: "app-web-1", ImageID: "sha256:1", Project: "app", Service: "web", ImageRef: "nginx:1.27"},
		{Name: "app-admin", ImageID: "sha256:1", Project: "app", Service: "admin", ImageRef: "nginx:1.27"},
		{Name: "other-1", ImageID: "sha256:1", Project: "other"},
		{Name: "byhand", ImageID: "sha256:1", ImageRef: "nginx:latest"},
	})
	want := []Image{{ID: "sha256:1", Apps: []string{"app", "other"}, Loose: []string{"byhand"}, Uses: []Use{
		{Owner: "app", Service: "admin", Ref: "nginx:1.27"},
		{Owner: "app", Service: "web", Ref: "nginx:1.27"},
		{Owner: "byhand", Ref: "nginx:latest"},
	}}}
	if !reflect.DeepEqual(images, want) {
		t.Fatalf("%+v, want %+v", images, want)
	}
}

func TestSameImagesWhateverTheirNames(t *testing.T) {
	a := []Image{{ID: "sha256:1", Size: 10, Apps: []string{"app"}, Uses: []Use{{Owner: "app", Service: "web", Ref: "nginx:1.27"}}}}
	if b := []Image{{ID: "sha256:1", Size: 10, Apps: []string{"app"}}}; !sameImages(a, b) {
		t.Fatal("a name alone makes two inventories differ")
	}
	if b := []Image{{ID: "sha256:1", Size: 10, Apps: []string{"app", "other"}}}; sameImages(a, b) {
		t.Fatal("another app on the image is no change")
	}
	if sameImages(a, nil) {
		t.Fatal("an empty inventory is the same")
	}
}

func TestIsID(t *testing.T) {
	for ref, want := range map[string]bool{
		"sha256:aa": true, "1a2b3c4d5e6f": true, "1a2b3c4d5e6f1a2b3c4d5e6f1a2b3c4d5e6f1a2b3c4d5e6f1a2b3c4d5e6f1a2b": true,
		"nginx:1.27": false, "redis": false, "ghcr.io/owner/app@sha256:aa": false, "deadbeef": false, "": false,
	} {
		if isID(ref) != want {
			t.Errorf("isID(%q) = %v", ref, !want)
		}
	}
}

// What Docker 27 answers, cut to the fields that are read.
func dockerStub(t *testing.T) *DockerSocket {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/containers/json", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("all") != "1" {
			t.Errorf("stopped containers are not asked for: %s", r.URL)
		}
		_, _ = w.Write([]byte(`[
		 {"Names":["/vaultwarden"],"Image":"vaultwarden/server:1.36.0","ImageID":"sha256:aa","Labels":{"com.docker.compose.project":"vaultwarden","com.docker.compose.service":"app"}},
		 {"Names":["/byhand"],"Image":"1a2b3c4d5e6f","ImageID":"sha256:bb","Labels":{}},
		 {"Names":["/vaultwarden-app-run-1"],"Image":"vaultwarden/server:1.36.0","ImageID":"sha256:aa","Labels":{"com.docker.compose.project":"vaultwarden","com.docker.compose.service":"app","com.docker.compose.oneoff":"True"}},
		 {"Names":["/gone"],"ImageID":"sha256:cc","Labels":{"com.docker.compose.project":"gone"}}]`))
	})
	mux.HandleFunc("/images/sha256:aa/json", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(`{"Size":310969164}`)) })
	mux.HandleFunc("/images/sha256:bb/json", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(`{"Size":5}`)) })
	mux.HandleFunc("/info", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"DockerRootDir":"/var/lib/docker"}`))
	})
	server := httptest.NewServer(mux)
	t.Cleanup(server.Close)

	return &DockerSocket{client: server.Client(), base: server.URL}
}

func TestDockerContainers(t *testing.T) {
	containers, err := dockerStub(t).Containers(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	// the image of "gone" was removed since: its container is listed with no size;
	// "byhand" was made from an id, which is no name to tell; neither is a container that
	// "docker compose run" made for one command
	want := []Container{
		{Name: "vaultwarden", ImageID: "sha256:aa", Project: "vaultwarden", ImageSize: 310969164, Service: "app", ImageRef: "vaultwarden/server:1.36.0"},
		{Name: "byhand", ImageID: "sha256:bb", ImageSize: 5},
		{Name: "vaultwarden-app-run-1", ImageID: "sha256:aa", Project: "vaultwarden", ImageSize: 310969164},
		{Name: "gone", ImageID: "sha256:cc", Project: "gone"},
	}
	if !reflect.DeepEqual(containers, want) {
		t.Fatalf("%+v\nwant %+v", containers, want)
	}
}

func TestDockerImageSize(t *testing.T) {
	docker := dockerStub(t)
	if size, err := docker.ImageSize(context.Background(), "sha256:aa"); err != nil || size != 310969164 {
		t.Fatalf("%d, err %v", size, err)
	}
	if _, err := docker.ImageSize(context.Background(), "sha256:gone"); err == nil {
		t.Fatal("no error for an image the daemon does not know")
	}
}

func TestDockerRootDir(t *testing.T) {
	if dir, err := dockerStub(t).RootDir(context.Background()); err != nil || dir != "/var/lib/docker" {
		t.Fatalf("%q, err %v", dir, err)
	}
}

func TestDockerDown(t *testing.T) {
	server := httptest.NewServer(http.NotFoundHandler())
	docker := &DockerSocket{client: server.Client(), base: server.URL}
	server.Close()
	if _, err := docker.Containers(context.Background()); err == nil {
		t.Fatal("no error from a daemon that does not answer")
	}
}

// What Podman's Docker-compatible API answers for an app AppManagement installed on it.
func podmanStub(t *testing.T, up bool) *DockerSocket {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/containers/json", func(w http.ResponseWriter, _ *http.Request) {
		if !up {
			http.Error(w, "down", http.StatusInternalServerError)
			return
		}
		_, _ = w.Write([]byte(`[{"Names":["/immich"],"Image":"ghcr.io/immich-app/immich-server:v2","ImageID":"sha256:dd","Labels":{"com.docker.compose.project":"immich","com.docker.compose.service":"server"}}]`))
	})
	mux.HandleFunc("/images/sha256:dd/json", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(`{"Size":7}`)) })
	server := httptest.NewServer(mux)
	t.Cleanup(server.Close)

	return &DockerSocket{client: server.Client(), base: server.URL, podman: true}
}

func here(yes bool) func() bool { return func() bool { return yes } }

func TestEnginesListBoth(t *testing.T) {
	engines := Engines{DockerSocket: dockerStub(t), Podman: podmanStub(t, true), Here: here(true)}
	containers, err := engines.Containers(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(containers) != 5 {
		t.Fatalf("%d containers, want Docker's 4 and Podman's 1: %+v", len(containers), containers)
	}
	want := Container{Name: "immich", ImageID: "sha256:dd", Project: "immich", Service: "server", ImageRef: "ghcr.io/immich-app/immich-server:v2", ImageSize: 7, Engine: EnginePodman}
	if containers[4] != want {
		t.Fatalf("%+v, want %+v", containers[4], want)
	}
	if size, err := engines.ImageSize(context.Background(), "sha256:dd"); err != nil || size != 7 {
		t.Fatalf("Podman's image: %d, err %v", size, err)
	}
	if size, err := engines.ImageSize(context.Background(), "sha256:aa"); err != nil || size != 310969164 {
		t.Fatalf("Docker's image: %d, err %v", size, err)
	}
	if _, err := engines.ImageSize(context.Background(), "sha256:gone"); err == nil || !strings.Contains(err.Error(), "docker") {
		t.Fatalf("an image neither has: err %v, want Docker's", err)
	}
}

// A box without Podman asks Docker alone, as before.
func TestEnginesWithoutPodman(t *testing.T) {
	engines := Engines{DockerSocket: dockerStub(t), Podman: podmanStub(t, true), Here: here(false)}
	containers, err := engines.Containers(context.Background())
	if err != nil || len(containers) != 4 {
		t.Fatalf("%d containers, err %v: want Docker's 4", len(containers), err)
	}
	if _, err := engines.ImageSize(context.Background(), "sha256:dd"); err == nil {
		t.Fatal("Podman was asked on a box without it")
	}
}

// A Podman that does not answer does not hold Docker's apps: they are listed, and the error
// says Podman's are missing.
func TestEnginesPodmanDown(t *testing.T) {
	engines := Engines{DockerSocket: dockerStub(t), Podman: podmanStub(t, false), Here: here(true)}
	containers, err := engines.Containers(context.Background())
	if !errors.Is(err, ErrPodmanDown) || !strings.Contains(err.Error(), "500") {
		t.Fatalf("err %v: want ErrPodmanDown with Podman's answer", err)
	}
	if len(containers) != 4 {
		t.Fatalf("%d containers, want Docker's 4", len(containers))
	}
}

// Podman's containers say so; an image both engines run is Docker's.
func TestGroupImagesEngine(t *testing.T) {
	images := GroupImages([]Container{
		{Name: "p-1", ImageID: "sha256:1", Project: "p", Engine: EnginePodman},
		{Name: "d-1", ImageID: "sha256:2", Project: "d"},
		{Name: "p-2", ImageID: "sha256:2", Project: "p", Engine: EnginePodman},
	})
	if images[0].Engine != EnginePodman || images[1].Engine != "" {
		t.Fatalf("%+v", images)
	}
}

func TestPodmanHere(t *testing.T) {
	t.Setenv("DOCKER_HOST", "")
	dir := t.TempDir()
	docker, podman := filepath.Join(dir, "docker.sock"), filepath.Join(dir, "podman.sock")
	if PodmanHere(podman, docker) {
		t.Error("no socket, and Podman is here")
	}
	if err := os.WriteFile(podman, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if !PodmanHere(podman, docker) {
		t.Error("Podman's socket alone, and Podman is not here")
	}
	if PodmanHere(podman, podman) {
		t.Error("Podman's socket is Docker's own (podman-docker), and it counts twice")
	}
	if err := os.WriteFile(docker, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if !PodmanHere(podman, docker) {
		t.Error("two engines, and Podman is not here")
	}
}

// As in AppManagement: with DOCKER_HOST set, Podman is here unless it is Podman's own address.
func TestPodmanHereDockerHost(t *testing.T) {
	dir := t.TempDir()
	podman := filepath.Join(dir, "podman.sock")
	if err := os.WriteFile(podman, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("DOCKER_HOST", "unix://"+podman)
	if PodmanHere(podman, podman) {
		t.Error("DOCKER_HOST is Podman's socket, and Podman counts twice")
	}
	t.Setenv("DOCKER_HOST", "tcp://127.0.0.1:2375")
	if !PodmanHere(podman, podman) {
		t.Error("DOCKER_HOST is another engine, and Podman is not here")
	}
}
