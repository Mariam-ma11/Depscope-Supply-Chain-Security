package phase5

import (
 "context"
 "crypto/tls"
 "crypto/x509"
 "errors"
 "fmt"
 "net"
 "net/mail"
 "net/smtp"
 "os"
 "strings"
 "time"
 "gorm.io/gorm"
)
func cancelEmails(tx *gorm.DB,id string)error{return tx.Exec("UPDATE phase5_email_outbox SET state='cancelled' WHERE scan_id=? AND state IN ('pending','sending')",id).Error}
func(s *Store)EmailSet(ctx context.Context,owner,id string,enabled bool)error{
 return s.DB.WithContext(ctx).Transaction(func(tx *gorm.DB)error{
 if e:=s.monitorScope(tx,owner,id);e!=nil{return e}
 q:=tx.Exec("UPDATE phase5_monitors SET email_enabled=? WHERE scan_id=? AND owner_id=? AND enabled",enabled,id,owner)
 if q.Error!=nil{return q.Error};if q.RowsAffected!=1{return ErrConflict}
 if !enabled{return cancelEmails(tx,id)};return nil
 })
}
type EmailNotice struct{ID,ScanID,Email string; NewCount,Attempts int}
type EmailSender interface{ Send(context.Context,EmailNotice)error }
func(s *Store)NotifyOnce(ctx context.Context,sender EmailSender)error{
 var n EmailNotice
 e:=s.DB.WithContext(ctx).Transaction(func(tx *gorm.DB)error{
 if e:=tx.Exec("UPDATE phase5_email_outbox SET state='failed' WHERE state='sending' AND attempts>=5 AND next_attempt<=now()").Error;e!=nil{return e}
 q:=tx.Raw("SELECT o.id,o.scan_id,o.new_count,o.attempts,u.email FROM phase5_email_outbox o JOIN phase5_monitors m ON m.scan_id=o.scan_id JOIN scans s ON s.id=m.scan_id JOIN projects p ON p.id=s.project_id AND p.owner_id=m.owner_id JOIN users u ON u.id=m.owner_id WHERE m.enabled AND m.email_enabled AND o.state IN ('pending','sending') AND o.attempts<5 AND o.next_attempt<=now() ORDER BY o.next_attempt LIMIT 1 FOR UPDATE OF o SKIP LOCKED").Scan(&n)
 if q.Error!=nil{return q.Error};if q.RowsAffected==0{return nil}
 n.Attempts++;return tx.Exec("UPDATE phase5_email_outbox SET state='sending',attempts=?,next_attempt=now()+interval '10 minutes' WHERE id=?",n.Attempts,n.ID).Error
 });if e!=nil||n.ID==""{return e}
 var active int64
 if e=s.DB.WithContext(ctx).Raw("SELECT count(*) FROM phase5_email_outbox o JOIN phase5_monitors m ON m.scan_id=o.scan_id WHERE o.id=? AND o.state='sending' AND o.attempts=? AND m.enabled AND m.email_enabled",n.ID,n.Attempts).Scan(&active).Error;e!=nil||active!=1{return e}
 c,cancel:=context.WithTimeout(ctx,20*time.Second);defer cancel()
 state:="sent";if sender.Send(c,n)!=nil{state="pending";if n.Attempts>=5{state="failed"}}
 return s.DB.WithContext(ctx).Exec("UPDATE phase5_email_outbox SET state=?,next_attempt=now()+interval '10 minutes' WHERE id=? AND attempts=? AND state='sending'",state,n.ID,n.Attempts).Error
}
func(s *Store)RunNotifier(ctx context.Context,sender EmailSender,report func(string)){
 for ctx.Err()==nil{if e:=s.NotifyOnce(ctx,sender);e!=nil&&report!=nil{report("email_outbox_unavailable")};select{case <-ctx.Done():return;case <-time.After(time.Minute):}}
}
type SMTPSender struct{ Addr,From,User,Password string }
func validAddress(v string)bool{a,e:=mail.ParseAddress(v);return e==nil&&a.Address==v&&!strings.ContainsAny(v,"\r\n")&&len(v)<=320}
func SMTPFromEnv()(*SMTPSender,error){
 s:=&SMTPSender{os.Getenv("DEPSCOPE_SMTP_ADDR"),os.Getenv("DEPSCOPE_SMTP_FROM"),os.Getenv("DEPSCOPE_SMTP_USER"),os.Getenv("DEPSCOPE_SMTP_PASSWORD")}
 if s.Addr==""&&s.From==""&&s.User==""&&s.Password==""{return nil,nil}
 h,p,e:=net.SplitHostPort(s.Addr);if e!=nil||h==""||p!="465"||!validAddress(s.From)||(s.User=="")!=(s.Password==""){return nil,errors.New("invalid implicit TLS SMTP configuration")};return s,nil
}
func(s *SMTPSender)Send(ctx context.Context,n EmailNotice)error{return s.sendTLS(ctx,n,nil)}
func(s *SMTPSender)sendTLS(ctx context.Context,n EmailNotice,roots *x509.CertPool)error{
 if !validAddress(n.Email)||!validAddress(s.From){return ErrInvalid}
 host,_,e:=net.SplitHostPort(s.Addr);if e!=nil{return e}
 dialer:=tls.Dialer{Config:&tls.Config{ServerName:host,MinVersion:tls.VersionTLS12,RootCAs:roots}}
 conn,e:=dialer.DialContext(ctx,"tcp",s.Addr);if e!=nil{return e};defer conn.Close()
 deadline,_:=ctx.Deadline();if deadline.IsZero(){deadline=time.Now().Add(20*time.Second)};_ = conn.SetDeadline(deadline)
 cl,e:=smtp.NewClient(conn,host);if e!=nil{return e};defer cl.Close()
 if s.User!=""{if e=cl.Auth(smtp.PlainAuth("",s.User,s.Password,host));e!=nil{return e}}
 if e=cl.Mail(s.From);e!=nil{return e};if e=cl.Rcpt(n.Email);e!=nil{return e}
 w,e:=cl.Data();if e!=nil{return e}
 // No source, packages, evidence, credentials or report links are included.
 msg:=fmt.Sprintf("From: %s\r\nTo: %s\r\nSubject: DEPSCOPE: new vulnerability advisory matches\r\nMessage-ID: <%s@depscope.local>\r\nDate: %s\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n%d new advisory match(es) on a monitored scan. Sign in to your DEPSCOPE account to review affected versions and remediation.\r\n",s.From,n.Email,n.ID,time.Now().UTC().Format(time.RFC1123Z),n.NewCount)
 if _,e=w.Write([]byte(msg));e!=nil{return e};return w.Close()
}

