// Operator-only runner for the existing real isolated six-job acceptance harness.
// No project is executed; the trusted Python harness submits original manifests
// via the local authenticated ZIP endpoint.
package main
import("bytes";"context";"crypto/sha256";"database/sql";"encoding/hex";"encoding/json";"errors";"flag";"fmt";"os";"os/exec";"path/filepath";"strings";"time";_ "github.com/jackc/pgx/v5/stdlib")
func extract(raw []byte)(json.RawMessage,error){
 for _,line:=range bytes.Split(raw,[]byte("\n")){if !bytes.HasPrefix(line,[]byte("BENCHMARK ")){continue};b:=bytes.TrimPrefix(line,[]byte("BENCHMARK "))
  var x struct{TP,FP,FN,TN int;Runs []json.RawMessage;Scope string;Precision,Recall,F1 *float64}
  if json.Unmarshal(b,&x)!=nil||x.TP<0||x.FP<0||x.FN<0||x.TN<0||x.TP+x.FP+x.FN+x.TN!=32||len(x.Runs)!=6||x.Scope==""{break}
  for _,p:=range []*float64{x.Precision,x.Recall,x.F1}{if p!=nil&&(*p<0||*p>1){return nil,errors.New("invalid metric")}}
  return json.RawMessage(b),nil
 };return nil,errors.New("no verifiable benchmark result")
}
func run()error{
 root:=flag.String("root","..","trusted checkout root (run from backend)");persist:=flag.Bool("persist",false,"persist measured report in configured PostgreSQL");flag.Parse()
 if os.Getenv("P5_ZIP_TOKEN")==""||os.Getenv("P5_ZIP_OTHER_TOKEN")==""{return errors.New("two disposable benchmark owner tokens required")}
 abs,e:=filepath.Abs(*root);if e!=nil{return e};raw,e:=os.ReadFile(filepath.Join(abs,"dataset","expected.json"));if e!=nil||len(raw)>1<<20{return errors.New("dataset unavailable")}
 digest:=sha256.Sum256(raw)
 ctx,cancel:=context.WithTimeout(context.Background(),25*time.Minute);defer cancel()
 cmd:=exec.CommandContext(ctx,"python3",filepath.Join(abs,"backend","scripts","phase5_benchmark.py"));cmd.Dir=abs
 // No output from arbitrary projects is forwarded. The script emits only control evidence.
 result,e:=cmd.Output();if len(result)>4<<20{return errors.New("benchmark output too large")}
 report,parseErr:=extract(result);if parseErr!=nil{return parseErr}
 var envelope map[string]any;if json.Unmarshal(report,&envelope)!=nil{return errors.New("invalid benchmark result")}
 envelope["dataset_sha256"]=hex.EncodeToString(digest[:]);envelope["recorded_at"]=time.Now().UTC();envelope["acceptance_passed"]=e==nil
 b,err:=json.Marshal(envelope);if err!=nil{return err}
 if *persist{dsn:=os.Getenv("DATABASE_URL");if strings.TrimSpace(dsn)==""{return errors.New("DATABASE_URL required")};db,err:=sql.Open("pgx",dsn);if err!=nil{return errors.New("database unavailable")};defer db.Close()
  if _,err=db.ExecContext(ctx,"INSERT INTO benchmark_runs(dataset_sha256,payload) VALUES ($1,CAST($2 AS jsonb))",hex.EncodeToString(digest[:]),string(b));err!=nil{return errors.New("benchmark persistence failed")}
 }
 fmt.Println("BENCHMARK "+string(b));if e!=nil{return errors.New("labelled controls failed acceptance threshold")};return nil
}
func main(){if e:=run();e!=nil{fmt.Fprintln(os.Stderr,e);os.Exit(1)}}
