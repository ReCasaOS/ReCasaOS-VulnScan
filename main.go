//go:generate bash -c "mkdir -p codegen && go run github.com/deepmap/oapi-codegen/cmd/oapi-codegen@v1.12.4 -generate types,server,spec -package codegen api/vuln_scan/openapi.yaml > codegen/vuln_scan_api.go"

package main

import (
	"context"
	_ "embed"
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/ReCasaOS/CasaOS-Common/external"
	"github.com/ReCasaOS/CasaOS-Common/model"
	"github.com/ReCasaOS/CasaOS-Common/utils/file"
	"github.com/ReCasaOS/CasaOS-Common/utils/logger"
	"github.com/ReCasaOS/ReCasaOS-VulnScan/common"
	"github.com/ReCasaOS/ReCasaOS-VulnScan/pkg/config"
	"github.com/ReCasaOS/ReCasaOS-VulnScan/pkg/threat"
	"github.com/ReCasaOS/ReCasaOS-VulnScan/route"
	"github.com/ReCasaOS/ReCasaOS-VulnScan/service"
	"github.com/coreos/go-systemd/daemon"
	"go.uber.org/zap"

	util_http "github.com/ReCasaOS/CasaOS-Common/utils/http"
)

var (
	commit = "private build"
	date   = "private build"

	//go:embed api/vuln_scan/openapi.yaml
	_docYAML string

	//go:embed build/sysroot/etc/casaos/vuln-scan.conf.sample
	_confSample string
)

const (
	dockerSocket = "/var/run/docker.sock"
	// podmanSocket is where AppManagement finds Podman, for the apps it installs there.
	podmanSocket = "/run/podman/podman.sock"
)

func main() {
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()

	// parse arguments and intialize
	{
		configFlag := flag.String("c", "", "config file path")
		versionFlag := flag.Bool("v", false, "version")

		flag.Parse()

		if *versionFlag {
			fmt.Printf("v%s\n", common.Version)
			os.Exit(0)
		}

		println("git commit:", commit)
		println("build date:", date)

		config.InitSetup(*configFlag, _confSample)

		logger.LogInit(config.AppInfo.LogPath, config.AppInfo.LogSaveName, config.AppInfo.LogFileExt)
	}

	events := service.Events{RuntimePath: config.CommonInfo.RuntimePath}
	if err := events.Register(ctx); err != nil {
		logger.Error("error when trying to register the event type - the alerts of the scans will not be discoverable", zap.Error(err))
	}

	docker := service.Engines{
		DockerSocket: service.NewDockerSocket(dockerSocket), Podman: service.NewPodmanSocket(podmanSocket),
		Here: func() bool { return service.PodmanHere(podmanSocket, dockerSocket) },
	}
	scanner, runner := newScanner(events, docker)
	api := &service.API{Scanner: scanner, DB: runner.DBUpdatedAt, Ctx: ctx}

	client := &http.Client{Timeout: 2 * time.Minute}
	lists := &service.Threat{
		Dir: config.AppInfo.StatePath, Now: time.Now, MinKEV: 500, MinEPSS: 100_000,
		Get: func(ctx context.Context, url string, max int64) ([]byte, error) {
			return threat.Fetch(ctx, client, url, max)
		},
	}
	// turned off, the lists are never loaded: Lists stays nil and the scan is what it was
	scanner.Threat = lists.Lists
	if config.ThreatInfo.Enabled {
		api.Threat = lists
	}

	// setup listener
	listener, err := net.Listen("tcp", net.JoinHostPort(common.Localhost, "0"))
	if err != nil {
		panic(err)
	}

	urlFilePath := filepath.Join(config.CommonInfo.RuntimePath, "vuln-scan.url")
	if err := file.CreateFileAndWriteContent(urlFilePath, "http://"+listener.Addr().String()); err != nil {
		logger.Error("error when creating address file", zap.Error(err),
			zap.Any("address", listener.Addr().String()),
			zap.Any("filepath", urlFilePath),
		)
	}

	// initialize routers and register at gateway
	{
		gateway, err := external.NewManagementService(config.CommonInfo.RuntimePath)
		if err != nil {
			panic(err)
		}

		for _, apiPath := range []string{route.V2APIPath, route.V2DocPath} {
			if err := gateway.CreateRoute(&model.Route{
				Path:   apiPath,
				Target: "http://" + listener.Addr().String(),
			}); err != nil {
				panic(err)
			}
		}
	}

	mux := &util_http.HandlerMultiplexer{
		HandlerMap: map[string]http.Handler{
			"v2":  route.InitV2Router(api),
			"doc": route.InitV2DocRouter(_docYAML),
		},
	}

	nightly := make(chan struct{})
	go func() {
		defer close(nightly)
		scanner.RunNightly(ctx)
	}()

	listing := service.StartThreat(ctx, config.ThreatInfo.Enabled, lists)

	following := make(chan struct{})
	go func() {
		defer close(following)
		scanner.Follow(ctx, docker.Changes)
	}()

	// notify systemd that we are ready
	{
		if supported, err := daemon.SdNotify(false, daemon.SdNotifyReady); err != nil {
			logger.Error("Failed to notify systemd that vulnerability scan service is ready", zap.Any("error", err))
		} else if supported {
			logger.Info("Notified systemd that vulnerability scan service is ready")
		} else {
			logger.Info("This process is not running as a systemd service.")
		}

		logger.Info("Vulnerability scan service is listening...", zap.Any("address", listener.Addr().String()))
	}

	s := &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second, // fix G112: Potential slowloris attack (see https://github.com/securego/gosec)
	}

	go func() {
		<-ctx.Done()

		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()

		if err := s.Shutdown(shutdownCtx); err != nil {
			logger.Error("error when shutting down the http server", zap.Error(err))
		}
	}()

	err = s.Serve(listener) // not using http.serve() to fix G114: Use of net/http serve function that has no support for setting timeouts (see https://github.com/securego/gosec)
	if err != nil && err != http.ErrServerClosed {
		panic(err)
	}

	cancel()
	<-nightly
	<-following
	<-listing
}

// newScanner wires the scanner to the box: Docker's socket and Podman's, the Trivy the archive
// ships, and app-management. The work folder (Trivy's cache and its temporary copies) is the
// one the configuration names, or one beside Docker's data; a pass that cannot find it scans
// nothing.
func newScanner(events service.Events, docker service.Engines) (*service.Scanner, service.LazyTrivy) {
	work := &service.Workspace{Fixed: config.AppInfo.WorkPath, Docker: docker.DockerSocket}
	podman := func() string {
		if docker.Here() {
			return podmanSocket
		}
		return ""
	}
	scanner := service.LazyTrivy{Bin: config.AppInfo.TrivyPath, Timeout: 20 * time.Minute, Work: work, MemoryHigh: "1536M", Podman: podman}
	appManagement := service.AppManagement{RuntimePath: config.CommonInfo.RuntimePath}

	return &service.Scanner{
		Docker: docker, Trivy: scanner, Busy: appManagement.Busy, Updates: appManagement.Updates,
		Free: service.FreeBytes, Publish: events.Publish, Now: time.Now,
		Dir: config.AppInfo.StatePath, TmpDir: work.Tmp,
	}, scanner
}
