// Command egress-guard probes proxy nodes for geo-blocks and rate limits, ranks standby nodes, and manages hot-switching.
package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"syscall"

	"github.com/jeblove/egress_guard/internal/common"
	"github.com/jeblove/egress_guard/internal/config"
	"github.com/jeblove/egress_guard/internal/guard"
)

var version = "dev"

type utc8LogWriter struct{}

func (utc8LogWriter) Write(p []byte) (int, error) {
	line := common.NowUTC8Str() + " " + string(p)
	_, err := os.Stderr.WriteString(line)
	return len(p), err
}

func main() {
	log.SetFlags(0)
	log.SetOutput(utc8LogWriter{})

	configPath := flag.String("config", "config.yaml", "Path to config.yaml")
	dryRun := flag.Bool("dry-run", false, "Probe and preview ranking/switching without modifying Sub-Store/OpenClash/Controller")
	forceSync := flag.Bool("force-sync", false, "Force Sub-Store/OpenClash sync even without changes")
	forceDiscovery := flag.Bool("force-discovery", false, "Force full-pool AI node discovery regardless of refresh interval")
	probeExcluded := flag.Bool("probe-excluded", false, "Probe already-excluded nodes immediately")
	limit := flag.Int("limit", 0, "Limit number of nodes to probe (for testing)")
	daemon := flag.Bool("daemon", false, "Run asynchronous dual-loop standby pool collection and active-node watchdog")
	status := flag.Bool("status", false, "Print tracked node statuses and exit")
	showVersion := flag.Bool("version", false, "Print version and exit")
	flag.Parse()

	if *showVersion {
		fmt.Printf("egress-guard %s\n", version)
		return
	}

	cfg, err := config.Load(*configPath)
	if err != nil {
		log.Printf("[ERROR] %v", err)
		os.Exit(1)
	}

	if *status {
		if err := guard.PrintStatus(cfg); err != nil {
			log.Printf("[ERROR] %v", err)
			os.Exit(1)
		}
		return
	}

	opts := guard.RunOptions{
		DryRun:         *dryRun,
		ForceSync:      *forceSync,
		ForceDiscovery: *forceDiscovery,
		ProbeExcluded:  *probeExcluded,
		Limit:          *limit,
	}

	if *daemon {
		ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
		defer stop()
		if err := guard.RunDaemon(ctx, cfg, opts, nil); err != nil {
			log.Printf("[ERROR] %v", err)
			os.Exit(1)
		}
		return
	}

	rc, err := guard.RunGuard(cfg, opts, nil)
	if err != nil {
		log.Printf("[ERROR] %v", err)
		os.Exit(1)
	}
	os.Exit(rc)
}
