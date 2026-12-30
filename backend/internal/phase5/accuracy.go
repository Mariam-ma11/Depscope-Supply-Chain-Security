package phase5
import("database/sql";"encoding/json";"errors";"github.com/gin-gonic/gin")
func(s *Store) accuracyEndpoint(c *gin.Context){
 var raw string
 e:=s.DB.WithContext(c.Request.Context()).Raw("SELECT payload::text FROM benchmark_runs ORDER BY id DESC LIMIT 1").Row().Scan(&raw)
 if errors.Is(e,sql.ErrNoRows){c.JSON(200,gin.H{"status":"not_run","report":nil});return};if e!=nil{respond(c,e);return}
 var v map[string]any;if len(raw)>4<<20||json.Unmarshal([]byte(raw),&v)!=nil{respond(c,ErrInvalid);return}
 c.JSON(200,gin.H{"status":"measured","report":v})
}
