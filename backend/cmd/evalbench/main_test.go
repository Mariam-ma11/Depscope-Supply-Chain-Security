package main
import "testing"
func TestExtract(t *testing.T){if _,e:=extract([]byte("BENCHMARK {\"tp\":32}"));e==nil{t.Fatal("accepted incomplete run")};if _,e:=extract([]byte("BENCHMARK {\"tp\":16,\"tn\":16,\"scope\":\"controls\",\"runs\":[{},{},{},{},{},{}],\"precision\":1,\"recall\":1,\"f1\":1}"));e!=nil{t.Fatal(e)}}
