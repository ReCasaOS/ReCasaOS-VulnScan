package service

import (
	"context"
	"net/http"
	"net/http/httptest"
	"reflect"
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
