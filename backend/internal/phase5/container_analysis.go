package phase5
import("database/sql";"encoding/json";"errors";"github.com/gin-gonic/gin";"scanova/backend/internal/api";"scanova/backend/pkg/scannercontract")
func(s *Store)containerAnalysis(c *gin.Context){
 ctx:=c.Request.Context();j,e:=s.Get(ctx,identity(c).UserID,c.Param("scan_id"));if e!=nil{respond(c,e);return}
 var payload,project string
 e=s.DB.WithContext(ctx).Raw("SELECT a.payload::text,s.project_id::text FROM container_analysis_reports a JOIN scans s ON s.id=a.scan_id JOIN projects p ON p.id=s.project_id WHERE a.scan_id=? AND p.owner_id=?",j.ScanID,identity(c).UserID).Row().Scan(&payload,&project)
 if errors.Is(e,sql.ErrNoRows){api.Failure(c,404,"CONTAINER_ANALYSIS_NOT_AVAILABLE","Run a new isolated scan");return}
 var report scannercontract.ContainerReport
 if e!=nil||len(payload)>4<<20||json.Unmarshal([]byte(payload),&report)!=nil||report.Schema!=scannercontract.ContainerSchema{api.Failure(c,503,"CONTAINER_ANALYSIS_UNAVAILABLE","Container report unavailable");return}
 c.JSON(200,gin.H{"scan_id":j.ScanID,"project_id":project,"analysis":report})
}
