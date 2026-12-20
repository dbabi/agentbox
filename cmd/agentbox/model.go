package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os/exec"
	"strings"
	"time"

	"agentbox/internal/llm"
	"agentbox/internal/llm/fetch"
)

// fetchWithin bounds one fetch below the unit's TimeoutStartSec=2h, so a slow link ends the run as an outside failure,
// exit 0, never as a unit systemd killed and marked failed.
const fetchWithin = 110 * time.Minute

// cmdModel is the local LLM's pinned model (#287): the three commands its units run, none an admin's.
//
//	agentbox model fetch     agentbox-model-fetch.service, as agentbox-model: the pin into the stage dir
//	agentbox model install   its root step (ExecStartPost=+): the staged file into place, then both routes
//	agentbox model ready     each instance's ExecStartPost=: waits for llama-server's /health
func cmdModel(args []string) error {
	if len(args) != 1 {
		return errors.New("model: expected fetch, install or ready")
	}
	switch args[0] {
	case "fetch":
		return modelFetch(context.Background(), fetch.Client(nil, ""), llm.StageDir)
	case "install":
		return modelInstall(llm.ModelsDir, llm.StageDir, startUnits)
	case "ready":
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute) // the units' TimeoutStartSec=
		defer cancel()
		return llm.WaitReady(ctx, llm.Listen)
	}
	return fmt.Errorf("model: unknown subcommand %q", args[0])
}

// modelFetch is the fetch unit's run: an outside failure, the network's or the host's, is logged and exits 0, so the
// unit never ends failed while the host is down; the timer tries again. A failure of the box's own fails the unit.
func modelFetch(ctx context.Context, c *http.Client, dir string) error {
	ctx, cancel := context.WithTimeout(ctx, fetchWithin)
	defer cancel()
	err := fetch.Fetch(ctx, c, dir)
	var o *fetch.Outside
	if errors.As(err, &o) {
		log.Printf("model fetch: %v; agentbox-model-fetch.timer tries again in 15 min", err)
		return nil
	}
	if err == nil {
		log.Printf("model fetch: %s staged, %d bytes, SHA-256 %s", llm.ModelName, llm.ModelBytes, llm.ModelSHA256)
	}
	return err
}

// modelInstall is the fetch unit's root step: the staged file into place (llm.Install), then the units that serve it,
// so both routes work with no reboot. With nothing staged, after a fetch that failed outside, it does nothing.
func modelInstall(models, stage string, start func(units ...string) error) error {
	done, err := llm.Install(models, stage)
	if err != nil {
		return fmt.Errorf("model install: %w", err)
	}
	if !done {
		log.Printf("model install: nothing staged; the model is not in place yet")
		return nil
	}
	log.Printf("model install: %s in place; starting %s", llm.ModelName, strings.Join(llm.AfterInstall, " "))
	return start(llm.AfterInstall...)
}

// startUnits starts units without waiting for their jobs: decide's instance loads its model on its own time.
func startUnits(units ...string) error {
	if out, err := exec.Command("systemctl", append([]string{"start", "--no-block", "--"}, units...)...).CombinedOutput(); err != nil {
		return fmt.Errorf("systemctl start %s: %v: %s", strings.Join(units, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}
