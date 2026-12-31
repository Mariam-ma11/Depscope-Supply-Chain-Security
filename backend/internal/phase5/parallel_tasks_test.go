package phase5

import (
 "context"
 "errors"
 "reflect"
 "sync/atomic"
 "testing"
 "time"
)

func TestParallelTasksOverlapAndPreservePersistenceOrder(t *testing.T) {
 ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
 defer cancel()
 started := make(chan string, len(kinds))
 release := make(map[string]chan struct{})
 for _, kind := range kinds { release[kind] = make(chan struct{}) }
 consumed := make(chan string, len(kinds))
 done := make(chan error, 1)
 go func() {
  done <- runParallelTasks(ctx, kinds, func(c context.Context, kind string) parallelTaskResult {
   started <- kind
   select { case <-release[kind]: case <-c.Done(): }
   return parallelTaskResult{kind:kind}
  }, func(r parallelTaskResult) error { consumed <- r.kind; return nil })
 }()
 seen := map[string]bool{}
 for range kinds {
  select { case k := <-started: seen[k] = true; case <-ctx.Done(): t.Fatal("all four scanners must start before any can finish") }
 }
 if len(seen) != 4 { t.Fatalf("expected four independent scanner starts, got %v", seen) }
 // Reverse execution completion order. Results must still commit in the
 // original order, especially SBOM before other component writers.
 for i := len(kinds)-1; i >= 0; i-- { close(release[kinds[i]]) }
 if err := <-done; err != nil { t.Fatal(err) }
 var order []string
 for range kinds { order = append(order, <-consumed) }
 if !reflect.DeepEqual(order,kinds) { t.Fatalf("persistence order %v, want %v",order,kinds) }
}

func TestParallelTasksPersistenceFailureCancelsAndJoins(t *testing.T) {
 ctx,cancel := context.WithTimeout(context.Background(),5*time.Second)
 defer cancel()
 started := make(chan struct{},len(kinds))
 ready := make(chan struct{})
 var exits atomic.Int32
 failure := errors.New("persistence failed")
 done := make(chan error,1)
 go func(){
  done <- runParallelTasks(ctx,kinds,func(c context.Context,k string)parallelTaskResult{
   defer exits.Add(1)
   started <- struct{}{}
   if k == kinds[0] { select {case <-ready:case <-c.Done():} } else { <-c.Done() }
   return parallelTaskResult{kind:k}
  },func(r parallelTaskResult)error{return failure})
 }()
 for range kinds {select{case <-started:case <-ctx.Done():t.Fatal("scanners did not overlap")}}
 close(ready)
 if err:=<-done; !errors.Is(err,failure){t.Fatalf("unexpected error: %v",err)}
 if exits.Load()!=int32(len(kinds)){t.Fatal("returned before all scanner cleanup completed")}
}

func TestParallelTasksParentCancelled(t *testing.T){
 ctx,cancel:=context.WithCancel(context.Background())
 cancel()
 var writes atomic.Int32
 err:=runParallelTasks(ctx,kinds,func(c context.Context,k string)parallelTaskResult{return parallelTaskResult{kind:k}},func(r parallelTaskResult)error{writes.Add(1);return nil})
 if !errors.Is(err,context.Canceled)||writes.Load()!=0{t.Fatalf("cancelled scan persisted results: %v",err)}
}
