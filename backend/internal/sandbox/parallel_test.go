package sandbox

import (
 "context"
 "io"
 "os"
 "testing"
 "time"
)

func TestFourIsolatedSandboxesRunTogether(t *testing.T) {
 ctx,cancel:=context.WithTimeout(context.Background(),5*time.Second)
 defer cancel()
 running:=make(chan string,4)
 release:=make(chan struct{})
 done:=make(chan error,4)
 r:=&Runner{config:Config{Image:id,Timeout:5*time.Second}}
 r.command=func(c context.Context,out io.Writer,args ...string)error{
  switch args[0]{
  case "image": _,_ = io.WriteString(out,"null")
  case "start":
   running <- args[2]
   select{case <-release:case <-c.Done():return c.Err()}
  case "inspect": _,_ = io.WriteString(out,"exited 0")
  }
  return nil
 }
 for _,kind:=range []string{"sbom","secret","dependency","container"}{
  go func(kind string){
   entry,args,err:=scannerPlan(kind)
   if err!=nil{done<-err;return}
   _,err=r.runPrepared(ctx,entry,args,func(_ context.Context,dst string)error{return os.Mkdir(dst,0755)})
   done<-err
  }(kind)
 }
 seen:=map[string]bool{}
 for i:=0;i<4;i++{
  select{case name:=<-running:seen[name]=true;case <-ctx.Done():t.Fatal("four isolated sandboxes could not overlap")}
 }
 close(release)
 for i:=0;i<4;i++{if err:=<-done;err!=nil{t.Fatal(err)}}
 if len(seen)!=4{t.Fatal("sandbox names were not unique")}
 if len(slots)!=0||cap(slots)!=4{t.Fatal("sandbox slots leaked or cap changed")}
}
