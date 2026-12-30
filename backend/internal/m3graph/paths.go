package m3graph
import "sort"
// ShortestPaths returns deterministic shortest predecessors from the supplied roots.
func ShortestPaths(roots []string,edges map[string][]string)map[string]string{
 sort.Strings(roots);q:=append([]string{},roots...);prev:=map[string]string{}
 for _,r:=range roots{prev[r]=""}
 for h:=0;h<len(q);h++{u:=q[h];sort.Strings(edges[u]);for _,v:=range edges[u]{if _,ok:=prev[v];!ok{prev[v]=u;q=append(q,v)}}}
 return prev
}
