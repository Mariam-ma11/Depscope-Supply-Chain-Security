package phase5
import "testing"
func TestSuppliedGraphExports(t *testing.T){
 g:=goResolvedPaths([]byte("example.org/root example.org/a@v1.0.0\nexample.org/root example.org/b@v1.0.0\nexample.org/a@v1.0.0 example.org/b@v1.0.0\n"),[]byte("module example.org/root\nrequire (\nexample.org/a v1.0.0\nexample.org/b v1.0.0 // indirect\n)\n"))
 if p:=g[coord("go","example.org/b","1.0.0")];p.Relationship!="transitive"||len(p.Path)!=3||p.Dev!=nil{t.Fatalf("unexpected Go path: %+v",p)}
 m:=mavenExportPaths([]byte(`{"groupId":"demo","artifactId":"root","children":[{"groupId":"org.demo","artifactId":"a","version":"1","children":[{"groupId":"org.demo","artifactId":"b","version":"2","scope":"test"}]}]}`))
 if p:=m[coord("maven","org.demo:b","2")];len(p.Path)!=3||p.Dev!=nil{t.Fatalf("unexpected Maven path: %+v",p)}
 p:=pipExportPaths([]byte(`{"installed":[{"requested":true,"metadata":{"name":"a","version":"1","requires_dist":["b==2","c; python_version < '3'"]}},{"metadata":{"name":"b","version":"2"}},{"metadata":{"name":"c","version":"3"}}]}`))
 if len(p[coord("pypi","b","2")].Path)!=3||len(p[coord("pypi","c","3")].Path)!=0{t.Fatal(p)}
}
