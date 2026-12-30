package m3graph
import "testing"
func TestShortestPaths(t *testing.T){v:=ShortestPaths([]string{"root"},map[string][]string{"root":{"a","b"},"a":{"b","c"},"b":{"root","c"}});if v["b"]!="root"||v["c"]!="a"||v["root"]!=""{t.Fatal(v)}}
