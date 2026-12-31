package phase5

import (
 "encoding/json"
 "os"
 "strings"
 "testing"

 "gorm.io/driver/postgres"
 "gorm.io/gorm"
 "gorm.io/gorm/logger"
)

func TestCoordinateJSONBCompatibility(t *testing.T) {
 key:=coord("Go","golang.org/x/net","v0.16.0")
 if strings.ContainsRune(key,0){t.Fatal("NUL in coordinate key")}
 if key!=coord("golang","golang.org/x/net","0.16.0"){t.Fatal("Go canonicalization regression")}
 if coord("npm","foo","1.0.0")==coord("npm","foo1","0.0"){t.Fatal("coordinate collision")}
 paths:=goManifestPaths([]byte("module fixture.example/test\nrequire golang.org/x/net v0.16.0\n"))
 raw,e:=json.Marshal(paths);if e!=nil{t.Fatal(e)}
 if strings.Contains(string(raw),`\u0000`){t.Fatal("PostgreSQL rejects NUL in JSONB")}
 var decoded map[string]DependencyPath
 if e=json.Unmarshal(raw,&decoded);e!=nil||len(decoded[key].Path)!=2{t.Fatalf("dependency path round trip failed: %v",e)}
 dsn:=os.Getenv("DEPSCOPE_PHASE5_TEST_DB")
 if dsn==""{t.Log("PostgreSQL round trip requires disposable test DB");return}
 db,e:=gorm.Open(postgres.Open(dsn),&gorm.Config{Logger:logger.Default.LogMode(logger.Silent)});if e!=nil{t.Fatal("disposable DB unavailable")}
 pool,e:=db.DB();if e!=nil{t.Fatal(e)};defer pool.Close()
 var stored string
 if e=db.Raw("SELECT CAST(? AS jsonb)::text",string(raw)).Row().Scan(&stored);e!=nil{t.Fatal("JSONB round trip failed")}
 decoded=nil
 if e=json.Unmarshal([]byte(stored),&decoded);e!=nil||len(decoded[key].Path)!=2{t.Fatal("stored dependency path missing")}
}
