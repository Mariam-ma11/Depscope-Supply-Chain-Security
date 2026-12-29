// Operator CLI: issue a short-lived personal bearer or revoke all of a user's tokens.
package main
import("context";"flag";"fmt";"os";"time";"scanova/backend/internal/config";"scanova/backend/internal/database";"scanova/backend/internal/phase5")
func main(){
 email:=flag.String("email","","invite email");ttl:=flag.Duration("ttl",24*time.Hour,"expiry (at most 7 days)");revoke:=flag.String("revoke-user","","revoke all tokens for user UUID");flag.Parse()
 if (*email=="")==(*revoke==""){fmt.Fprintln(os.Stderr,"Specify exactly one operation");os.Exit(2)}
 cfg,e:=config.Load();if e!=nil||!cfg.Phase5Enabled{fmt.Fprintln(os.Stderr,"Enable Phase 5 and configure database");os.Exit(1)}
 ctx,cancel:=context.WithTimeout(context.Background(),15*time.Second);defer cancel()
 db,e:=database.Open(ctx,cfg);if e!=nil{fmt.Fprintln(os.Stderr,"Database unavailable");os.Exit(1)};defer db.Close()
 s:=phase5.New(db.DB)
 if *revoke!=""{if s.RevokeUser(ctx,*revoke)!=nil{fmt.Fprintln(os.Stderr,"Revocation failed");os.Exit(1)};fmt.Println("Revoked");return}
 token,owner,e:=s.Issue(ctx,*email,*ttl);if e!=nil{fmt.Fprintln(os.Stderr,"Invitation failed");os.Exit(1)}
 fmt.Fprintln(os.Stderr,"User:",owner,"— share token privately; shown once")
 fmt.Println(token)
}
