// Command egress-guard probes proxy nodes for geo-blocks and syncs exclusions to Sub-Store.
package main

import (
	"flag"
	"fmt"
	"log"
	"os"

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
	dryRun := flag.Bool("dry-run", false, "Probe and log without modifying Sub-Store/OpenClash")
	forceSync := flag.Bool("force-sync", false, "Force Sub-Store/OpenClash sync even without changes")
	probeExcluded := flag.Bool("probe-excluded", false, "Probe already-excluded nodes immediately")
	limit := flag.Int("limit", 0, "Limit number of nodes to probe (for testing)")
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

	rc, err := guard.RunGuard(cfg, guard.RunOptions{
		DryRun:        *dryRun,
		ForceSync:     *forceSync,
		ProbeExcluded: *probeExcluded,
		Limit:         *limit,
	}, nil)
	if err != nil {
		log.Printf("[ERROR] %v", err)
		os.Exit(1)
	}
	os.Exit(rc)
}
