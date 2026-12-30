package phase5
import("context";"encoding/json";"net/http";"net/http/httptest";"testing";"os";"time")
func TestOSVMonitorBatchesPaginationAndFailure(t *testing.T){
 calls:=0
 srv:=httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){
  var body struct{Queries []struct{Package struct{PURL string};PageToken string `json:"page_token"`}}
  if r.Method!="POST"||json.NewDecoder(r.Body).Decode(&body)!=nil{t.Error("bad request");w.WriteHeader(400);return}
  calls++
  if calls==1{if len(body.Queries)!=2||body.Queries[0].Package.PURL!="pkg:npm/lodash@4.17.20"{t.Error("coordinate mismatch")};_,_=w.Write([]byte(`{"results":[{"vulns":[{"id":"CVE-2021-23337"}],"next_page_token":"next"},{}]}`));return}
  if calls==2{if len(body.Queries)!=1||body.Queries[0].PageToken!="next"{t.Error("wrong next page")};_,_=w.Write([]byte(`{"results":[{"vulns":[{"id":"GHSA-test-1234"}]}]}`));return}
  _,_=w.Write([]byte(`{"results":[]}`))
 }));defer srv.Close()
 p:=&OSVMonitor{Client:srv.Client(),Endpoint:srv.URL}
 rows,e:=p.Query(context.Background(),[]string{"pkg:npm/lodash@4.17.20","pkg:pypi/requests@2.31.0"});if e!=nil||len(rows)!=2||rows[1].PURL!=rows[0].PURL{t.Fatal("pagination failed",e)}
 if _,e=p.Query(context.Background(),[]string{"pkg:npm/lodash@4.17.20"});e==nil{t.Fatal("mismatched response accepted")}
 for _,bad:=range []string{"pkg:npm/foo@1?secret=abc","pkg:docker/foo@1","pkg:npm/foo@%0A","pkg:npm/foo@%junk","pkg:npm/foo"}{if validMonitorPURL(bad){t.Fatal("unsupported purl accepted",bad)}}
}


func TestLiveMonitorOSV(t *testing.T){
 if os.Getenv("DEPSCOPE_M2_LIVE_ONLINE")!="yes"{t.Skip("live network opt in")}
 ctx,cancel:=context.WithTimeout(context.Background(),time.Minute);defer cancel()
 rows,e:=NewOSVMonitor().Query(ctx,[]string{"pkg:npm/lodash@4.17.20"})
 if e!=nil||len(rows)==0{t.Fatal("known historical vulnerable version not returned",e)}
 t.Log("PASS current public OSV package matching",len(rows))
}
