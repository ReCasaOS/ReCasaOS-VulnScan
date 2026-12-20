package service

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"time"
)

// Container is one container of the box, running or not, and the image it was made from.
type Container struct {
	Name    string
	ImageID string
	// Project is the compose project, which is the app; empty for a container made by hand.
	Project string
	// Service is its service in that compose project; empty for a container made by hand.
	Service string
	// ImageRef is the image as the container names it, as "linuxserver/jellyfin:10.9.11"; empty
	// when it names an id.
	ImageRef string
	// ImageSize is 0 when the image is gone.
	ImageSize int64
	// Engine is EnginePodman for a container of Podman, empty for Docker's.
	Engine string
}

// EnginePodman names Podman's containers and images; Docker's name none, so that what a box
// without Podman keeps is what it kept before.
const EnginePodman = "podman"

// ErrPodmanDown is the listing of Docker's containers alone: Podman is on the box and did not
// answer.
var ErrPodmanDown = errors.New("podman does not answer: its apps keep their last results")

// Image is one image to scan, and who uses it.
type Image struct {
	ID   string
	Size int64
	// Apps are the compose projects with a container of this image.
	Apps []string
	// Loose are the containers of this image that belong to no compose project.
	Loose []string
	// Uses says how the containers of this image name it, and as which service: what a person
	// knows the image by. Only the containers that say either are kept.
	Uses []Use `json:",omitempty"`
	// Engine is EnginePodman for an image only Podman's containers use; empty for Docker's.
	Engine string `json:",omitempty"`

	// stale: Podman did not answer, and the image is the last pass's, kept unscanned.
	stale bool
}

// Use is how one container names its image.
type Use struct {
	// Owner is the compose project, or the container's name when it belongs to none.
	Owner   string
	Service string
	Ref     string
}

func (a Use) compare(b Use) int {
	return cmp.Or(strings.Compare(a.Owner, b.Owner), strings.Compare(a.Service, b.Service), strings.Compare(a.Ref, b.Ref))
}

// sameImages says whether two inventories hold the same images for the same apps and loose
// containers, whatever the names their containers give them.
func sameImages(a, b []Image) bool {
	return slices.EqualFunc(a, b, func(x, y Image) bool {
		return x.ID == y.ID && x.Size == y.Size && slices.Equal(x.Apps, y.Apps) && slices.Equal(x.Loose, y.Loose)
	})
}

// isID says whether a container names its image by an id: "sha256:…", or the bare hex of one.
func isID(ref string) bool {
	if strings.HasPrefix(ref, "sha256:") {
		return true
	}
	if len(ref) < 12 || len(ref) > 64 {
		return false
	}

	return strings.Trim(ref, "0123456789abcdef") == ""
}

// GroupImages gives one entry per image, sorted by id, with its apps and loose containers
// sorted and named once.
func GroupImages(containers []Container) []Image {
	byID := map[string]*Image{}
	for _, c := range containers {
		image := byID[c.ImageID]
		if image == nil {
			image = &Image{ID: c.ImageID, Size: c.ImageSize, Engine: c.Engine}
			byID[c.ImageID] = image
		}
		if c.Engine == "" {
			image.Engine = "" // an image both engines have is read from Docker (trivy.Args)
		}
		owner := c.Project
		if c.Project != "" {
			image.Apps = append(image.Apps, c.Project)
		} else {
			image.Loose = append(image.Loose, c.Name)
			owner = c.Name
		}
		if c.Service != "" || c.ImageRef != "" {
			image.Uses = append(image.Uses, Use{Owner: owner, Service: c.Service, Ref: c.ImageRef})
		}
	}

	images := make([]Image, 0, len(byID))
	for _, image := range byID {
		slices.Sort(image.Apps)
		slices.Sort(image.Loose)
		image.Apps, image.Loose = slices.Compact(image.Apps), slices.Compact(image.Loose)
		slices.SortFunc(image.Uses, Use.compare)
		image.Uses = slices.Compact(image.Uses)
		images = append(images, *image)
	}
	slices.SortFunc(images, func(a, b Image) int { return strings.Compare(a.ID, b.ID) })

	return images
}

// Docker is what the scanner asks of the Docker daemon.
type Docker interface {
	Containers(ctx context.Context) ([]Container, error)
	RootDir(ctx context.Context) (string, error)
	// ImageSize is the size of an image, by id or name, in bytes.
	ImageSize(ctx context.Context, id string) (int64, error)
}

// DockerSocket asks the daemon on its unix socket. Three reads need no client library.
type DockerSocket struct {
	client *http.Client
	// stream has no time limit: it reads the daemon's events for as long as they come.
	stream *http.Client
	base   string
	// podman is Podman's Docker-compatible API, which names a removed container otherwise.
	podman bool
}

func NewDockerSocket(path string) *DockerSocket {
	transport := &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", path)
	}}

	return &DockerSocket{
		base:   "http://docker",
		client: &http.Client{Timeout: 30 * time.Second, Transport: transport},
		stream: &http.Client{Transport: transport},
	}
}

// NewPodmanSocket asks Podman on its socket, through the Docker-compatible API it serves there:
// the one AppManagement installs apps on Podman with, compose labels and all.
func NewPodmanSocket(path string) *DockerSocket {
	podman := NewDockerSocket(path)
	podman.podman = true

	return podman
}

// PodmanHere says Podman's socket is there, and is not Docker's own (podman-docker links one to
// the other: the same engine, which Docker names), as AppManagement's engine.PodmanHere: when
// DOCKER_HOST is set, Podman is here unless DOCKER_HOST is Podman's own address. A look at the
// disk, no question asked: most boxes have no Podman and must pay nothing for it.
func PodmanHere(podmanSocket, dockerSocket string) bool {
	podman, err := os.Stat(podmanSocket)
	if err != nil {
		return false
	}
	if host := os.Getenv("DOCKER_HOST"); host != "" {
		return host != "unix://"+podmanSocket
	}
	docker, err := os.Stat(dockerSocket)

	return err != nil || !os.SameFile(podman, docker)
}

func (d *DockerSocket) get(ctx context.Context, path string, into interface{}) (status int, err error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, d.base+path, nil)
	if err != nil {
		return 0, err
	}
	response, err := d.client.Do(request)
	if err != nil {
		return 0, err
	}
	defer response.Body.Close()

	if response.StatusCode != http.StatusOK {
		return response.StatusCode, fmt.Errorf("%s answered %s to %s", d.name(), response.Status, path)
	}

	return response.StatusCode, json.NewDecoder(io.LimitReader(response.Body, 64<<20)).Decode(into)
}

// Containers lists every container, stopped ones too: a stopped app is still installed.
func (d *DockerSocket) Containers(ctx context.Context) ([]Container, error) {
	var listed []struct {
		Names   []string
		Image   string
		ImageID string
		Labels  map[string]string
	}
	if _, err := d.get(ctx, "/containers/json?all=1", &listed); err != nil {
		return nil, err
	}

	sizes := map[string]int64{}
	containers := make([]Container, 0, len(listed))
	for _, l := range listed {
		if _, asked := sizes[l.ImageID]; !asked {
			var image struct{ Size int64 }
			// an image removed since its container was made answers 404: no size, and the scan says why
			if status, err := d.get(ctx, "/images/"+url.PathEscape(l.ImageID)+"/json", &image); err != nil && status != http.StatusNotFound {
				return nil, err
			}
			sizes[l.ImageID] = image.Size
		}

		name := ""
		if len(l.Names) > 0 {
			name = strings.TrimPrefix(l.Names[0], "/")
		}
		// a container made from an id, or whose tag was since moved to another image, is listed by id
		service, ref := l.Labels["com.docker.compose.service"], l.Image
		if isID(ref) {
			ref = ""
		}
		// "docker compose run" makes a container for one command: it is of the app, and names
		// nothing, or a job run every minute would have the names change every minute
		if l.Labels["com.docker.compose.oneoff"] == "True" {
			service, ref = "", ""
		}
		engine := ""
		if d.podman {
			engine = EnginePodman
		}
		containers = append(containers, Container{
			Name: name, ImageID: l.ImageID, Project: l.Labels["com.docker.compose.project"], ImageSize: sizes[l.ImageID],
			Service: service, ImageRef: ref, Engine: engine,
		})
	}

	return containers, nil
}

// Changes calls on each time a container is made or removed, until the daemon's stream of
// events ends or ctx does; it always returns an error. A container is made when an app is
// installed, updated or changed, and removed with the app: not when it is restarted.
func (d *DockerSocket) Changes(ctx context.Context, on func()) error {
	removed := "destroy"
	if d.podman {
		removed = "remove" // Podman's compatible API keeps its own name for it
	}
	filters := url.QueryEscape(`{"type":["container"],"event":["create","` + removed + `"]}`)
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, d.base+"/events?filters="+filters, nil)
	if err != nil {
		return err
	}
	response, err := d.stream.Do(request)
	if err != nil {
		return err
	}
	defer response.Body.Close()

	if response.StatusCode != http.StatusOK {
		return fmt.Errorf("%s answered %s to /events", d.name(), response.Status)
	}
	for events := json.NewDecoder(response.Body); ; on() {
		var event struct{}
		if err := events.Decode(&event); err != nil {
			return err
		}
	}
}

// ImageSize is the size of an image on the box, by id or name.
func (d *DockerSocket) ImageSize(ctx context.Context, id string) (int64, error) {
	var image struct{ Size int64 }
	if _, err := d.get(ctx, "/images/"+url.PathEscape(id)+"/json", &image); err != nil {
		return 0, err
	}

	return image.Size, nil
}

// RootDir is where Docker keeps its data.
func (d *DockerSocket) RootDir(ctx context.Context) (string, error) {
	var info struct{ DockerRootDir string }
	if _, err := d.get(ctx, "/info", &info); err != nil {
		return "", err
	}
	if info.DockerRootDir == "" {
		return "", fmt.Errorf("docker does not say where its data is")
	}

	return info.DockerRootDir, nil
}

func (d *DockerSocket) name() string {
	if d.podman {
		return "podman"
	}

	return "docker"
}

// podmanListTimeout is how long Podman has to list what it runs, as AppManagement gives it.
const podmanListTimeout = 5 * time.Second

// Engines is Docker, and Podman while the box has it: AppManagement installs apps on either. It
// asks Docker alone on a box without Podman, as before. Where Docker keeps its data stays the
// workspace (Workspace).
type Engines struct {
	*DockerSocket
	Podman *DockerSocket
	// Here says Podman is on the box now (PodmanHere): it can be installed while the service runs.
	Here func() bool
}

func (e Engines) podman() *DockerSocket {
	if e.Podman == nil || e.Here == nil || !e.Here() {
		return nil
	}

	return e.Podman
}

// Containers lists the containers of both engines. A Podman that does not answer does not hold
// Docker's apps, as in AppManagement: Docker's containers are given, with ErrPodmanDown, and
// the scanner keeps what it knew of Podman's (Scanner.images).
func (e Engines) Containers(ctx context.Context) ([]Container, error) {
	containers, err := e.DockerSocket.Containers(ctx)
	podman := e.podman()
	if err != nil || podman == nil {
		return containers, err
	}
	ctx, cancel := context.WithTimeout(ctx, podmanListTimeout)
	defer cancel()
	more, err := podman.Containers(ctx)
	if err != nil {
		// not logged: the pass keeps it as its last error, and Follow asks every few seconds
		return containers, fmt.Errorf("%w (%w)", ErrPodmanDown, err)
	}

	return append(containers, more...), nil
}

// ImageSize asks Docker, then Podman for an image Docker does not have: Trivy reads it in that
// order too (trivy.Args). A name both engines have is Docker's.
func (e Engines) ImageSize(ctx context.Context, id string) (int64, error) {
	size, err := e.DockerSocket.ImageSize(ctx, id)
	podman := e.podman()
	if err == nil || podman == nil {
		return size, err
	}
	if size, errPodman := podman.ImageSize(ctx, id); errPodman == nil {
		return size, nil
	}

	return 0, err
}

// podmanRetryMax is the longest wait before Podman's stream of events is asked again. A var, so
// tests can shorten it.
var podmanRetryMax = 5 * time.Minute

// Changes follows Docker's events, and Podman's beside them (followPodman). It ends when
// Docker's stream does, as DockerSocket.Changes: Podman's ending does not stop Docker's.
func (e Engines) Changes(ctx context.Context, on func()) error {
	if e.Podman == nil || e.Here == nil {
		return e.DockerSocket.Changes(ctx, on)
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	done := make(chan struct{})
	go func() {
		defer close(done)
		e.followPodman(ctx, on)
	}()
	err := e.DockerSocket.Changes(ctx, on)
	cancel()
	<-done

	return err
}

// followPodman reads Podman's events while it is on the box, until ctx ends. Each time its
// stream is asked (again), on is called: Podman may have made or removed containers while it
// was not followed. A Podman that is not there is looked for every followRetry, so one
// installed later is followed at once; a stream that keeps failing is asked less and less
// often, up to podmanRetryMax, so a Podman down costs little.
func (e Engines) followPodman(ctx context.Context, on func()) {
	wait := followRetry
	for {
		if !e.Here() {
			wait = followRetry
		} else {
			on()
			start := time.Now()
			_ = e.Podman.Changes(ctx, on)
			if time.Since(start) > podmanRetryMax {
				wait = followRetry // it was followed for a while: a new failure starts again short
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
		wait = min(2*wait, podmanRetryMax)
	}
}
