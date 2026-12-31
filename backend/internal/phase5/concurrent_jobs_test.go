package phase5
import("context";"testing";"time";"sync/atomic")
func TestConcurrentJobBatchJoins(t *testing.T){
 ctx,cancel:=context.WithTimeout(context.Background(),5*time.Second);defer cancel()
 jobs:=[]Job{{ScanID:"a"},{ScanID:"b"}}
 started:=make(chan string,2);release:=make(chan struct{});done:=make(chan struct{})
 var finished atomic.Int32
 go func(){runJobBatch(ctx,jobs,func(c context.Context,j Job){started<-j.ScanID;select{case <-release:case <-c.Done():};finished.Add(1)});close(done)}()
 seen:=map[string]bool{}
 for range jobs{select{case id:=<-started:seen[id]=true;case <-ctx.Done():t.Fatal("jobs were not concurrent")}}
 close(release)
 select{case <-done:case <-ctx.Done():t.Fatal("batch failed to join")}
 if len(seen)!=2||finished.Load()!=2{t.Fatal("jobs not joined")}
}
