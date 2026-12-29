package phase5
import(
 "database/sql"
 "encoding/json"
 "errors"
 "github.com/gin-gonic/gin"
 "scanova/backend/internal/api"
 "scanova/backend/internal/m3graph"
)
func(s *Store)graph(c *gin.Context){
 ctx:=c.Request.Context()
 j,e:=s.Get(ctx,identity(c).UserID,c.Param("scan_id"));if e!=nil{respond(c,e);return}
 var payload,projectID string
 e=s.DB.WithContext(ctx).Raw("SELECT g.payload::text,s.project_id::text FROM sbom_graph_reports g JOIN scans s ON s.id=g.scan_id JOIN projects p ON p.id=s.project_id WHERE g.scan_id=? AND p.owner_id=?",j.ScanID,identity(c).UserID).Row().Scan(&payload,&projectID)
 if errors.Is(e,sql.ErrNoRows){api.Failure(c,404,"GRAPH_NOT_AVAILABLE","No verified dependency graph for this scan; run a new isolated scan");return}
 if e!=nil||len(payload)>m3graph.MaxProjection||!json.Valid([]byte(payload)){api.Failure(c,503,"GRAPH_UNAVAILABLE","Stored dependency graph unavailable");return}
 c.JSON(200,gin.H{"scan_id":j.ScanID,"project_id":projectID,"graph":json.RawMessage(payload)})
}
