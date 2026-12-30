package phase5

import (
 "bufio"
 "context"
 "crypto/ecdsa"
 "crypto/elliptic"
 "crypto/rand"
 "crypto/tls"
 "crypto/x509"
 "crypto/x509/pkix"
 "fmt"
 "math/big"
 "net"
 "strings"
 "testing"
 "time"
)

// A real TLS and SMTP exchange with an isolated local sink, never an outside
// mailbox. Production continues to require the operating system trust store.
func TestSMTPTLSDelivery(t *testing.T){
 key,e:=ecdsa.GenerateKey(elliptic.P256(),rand.Reader);if e!=nil{t.Fatal(e)}
 tmpl:=&x509.Certificate{SerialNumber:big.NewInt(1),Subject:pkix.Name{CommonName:"local SMTP test"},NotBefore:time.Now().Add(-time.Hour),NotAfter:time.Now().Add(time.Hour),IsCA:true,BasicConstraintsValid:true,KeyUsage:x509.KeyUsageCertSign|x509.KeyUsageDigitalSignature,ExtKeyUsage:[]x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},IPAddresses:[]net.IP{net.ParseIP("127.0.0.1")}}
 der,e:=x509.CreateCertificate(rand.Reader,tmpl,tmpl,&key.PublicKey,key);if e!=nil{t.Fatal(e)}
 cert,e:=x509.ParseCertificate(der);if e!=nil{t.Fatal(e)};roots:=x509.NewCertPool();roots.AddCert(cert)
 listener,e:=tls.Listen("tcp","127.0.0.1:0",&tls.Config{Certificates:[]tls.Certificate{{Certificate:[][]byte{der},PrivateKey:key}},MinVersion:tls.VersionTLS12});if e!=nil{t.Fatal(e)};defer listener.Close()
 messages:=make(chan string,1);errs:=make(chan error,1)
 go func(){
  conn,e:=listener.Accept();if e!=nil{errs<-e;return};defer conn.Close();_ = conn.SetDeadline(time.Now().Add(5*time.Second))
  b:=bufio.NewReader(conn);write:=func(s string)error{_,e:=fmt.Fprint(conn,s+"\r\n");return e}
  if e=write("220 local sink");e!=nil{errs<-e;return}
  var data strings.Builder;inData:=false
  for{
   line,e:=b.ReadString('\n');if e!=nil{errs<-e;return}
   if inData{if line==".\r\n"{if e=write("250 accepted");e!=nil{errs<-e;return};messages<-data.String();return};data.WriteString(line);continue}
   switch{
   case strings.HasPrefix(line,"EHLO "):e=write("250 local sink")
   case line=="MAIL FROM:<sender@example.invalid>\r\n":e=write("250 ok")
   case line=="RCPT TO:<recipient@example.invalid>\r\n":e=write("250 ok")
   case line=="DATA\r\n":inData=true;e=write("354 end with dot")
   default:e=write("550 unexpected command")
   };if e!=nil{errs<-e;return}
  }
 }()
 ctx,cancel:=context.WithTimeout(context.Background(),5*time.Second);defer cancel()
 sender:=&SMTPSender{Addr:listener.Addr().String(),From:"sender@example.invalid"}
 if e=sender.sendTLS(ctx,EmailNotice{ID:"notice-01",ScanID:"private-scan-id",Email:"recipient@example.invalid",NewCount:2},roots);e!=nil{t.Fatal(e)}
 select{case msg:=<-messages:if !strings.Contains(msg,"2 new advisory match(es)")||!strings.Contains(msg,"Message-ID: <notice-01@depscope.local>")||strings.Contains(msg,"private-scan-id"){t.Fatal("unexpected email content")};case e:=<-errs:t.Fatal(e);case <-ctx.Done():t.Fatal(ctx.Err())}
 // The same self-signed endpoint cannot be trusted by production defaults.
 go func(){c,e:=listener.Accept();if e==nil{defer c.Close();_ = c.SetDeadline(time.Now().Add(3*time.Second));_ = c.(*tls.Conn).Handshake()}}()
 if e=sender.Send(ctx,EmailNotice{ID:"notice-02",Email:"recipient@example.invalid",NewCount:1});e==nil{t.Fatal("untrusted certificate accepted")}
}
