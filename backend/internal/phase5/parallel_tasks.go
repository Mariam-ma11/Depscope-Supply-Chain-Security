package phase5

import (
	"context"
	"sync"

	"scanova/backend/pkg/scannercontract"
)

type parallelTaskResult struct {
	kind, version, code string
	result *scannercontract.Result
	durationMS int64
}

// runParallelTasks starts all independent scanner tasks. The caller consumes
// completions serially in the original persistence order, preserving the
// SBOM-first inventory semantics even if another scanner finishes first. Cancellation
// or a failed persistence operation stops all remaining work and joins every
// task before returning, so no task can access an already-cleaned workspace.
func runParallelTasks(parent context.Context, tasks []string, run func(context.Context, string) parallelTaskResult, consume func(parallelTaskResult) error) error {
	ctx, cancel := context.WithCancel(parent)
	results := make(chan parallelTaskResult, len(tasks))
	var wg sync.WaitGroup
	defer func() { cancel(); wg.Wait() }()
	for _, kind := range tasks {
		wg.Add(1)
		go func(kind string) {
			defer wg.Done()
			if ctx.Err() != nil { return }
			results <- run(ctx, kind)
		}(kind)
	}
	pending := make(map[string]parallelTaskResult, len(tasks))
	next := 0
	for range tasks {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case item := <-results:
			if err := ctx.Err(); err != nil { return err }
			pending[item.kind] = item
			for next < len(tasks) {
				ready, ok := pending[tasks[next]]
				if !ok { break }
				if err := ctx.Err(); err != nil { return err }
				if err := consume(ready); err != nil { return err }
				delete(pending, tasks[next])
				next++
			}
		}
	}
	return ctx.Err()
}
