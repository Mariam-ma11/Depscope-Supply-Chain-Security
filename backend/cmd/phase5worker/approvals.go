package main

import (
 "crypto/sha256"
 "encoding/json"
 "errors"
 "fmt"
 "io"
 "os"
 "path/filepath"
 "regexp"
 "strings"
 "scanova/backend/internal/validation"
)

var imageCommit=regexp.MustCompile("^[a-f0-9]{40}$")
var imageDigest=regexp.MustCompile("^[a-f0-9]{64}$")

// Only an operator-created approval under a private directory can select a
// digest-addressed archive. Sandbox.copyImage verifies the exact bytes again.
func approvedImage(dir,owner,repo,commit string)(string,string,error){
 bad:=errors.New("invalid approval")
 if !validation.UUID(owner)||!strings.HasPrefix(repo,"https://github.com/")||!imageCommit.MatchString(commit){return "","",bad}
 st,err:=os.Lstat(dir)
 if err!=nil||!st.IsDir()||st.Mode().Perm()!=0700{return "","",bad}
 name:=fmt.Sprintf("%x.json",sha256.Sum256([]byte(owner+"\x00"+repo+"\x00"+commit)))
 file:=filepath.Join(dir,name)
 info,err:=os.Lstat(file)
 if os.IsNotExist(err){return "","",nil}
 if err!=nil||!info.Mode().IsRegular()||info.Mode().Perm()&0077!=0||info.Size()>4096{return "","",bad}
 h,err:=os.Open(file);if err!=nil{return "","",bad};defer h.Close()
 opened,err:=h.Stat();if err!=nil||!os.SameFile(info,opened){return "","",bad}
 raw,err:=io.ReadAll(io.LimitReader(h,4097))
 var a struct{Owner, Repository, Commit, SHA256 string}
 if err!=nil||len(raw)>4096||json.Unmarshal(raw,&a)!=nil||a.Owner!=owner||a.Repository!=repo||a.Commit!=commit||!imageDigest.MatchString(a.SHA256){return "","",bad}
 return filepath.Join(dir,a.SHA256+".tar"),a.SHA256,nil
}
