//go:build linux

package sourceprep

import (
 "bytes"
 "context"
 "errors"
 "io"
 "os"
 "os/exec"
 "path/filepath"
 "strconv"
 "strings"
 "syscall"
 "time"
)

// HistoryPack is a private, bounded bare Git object store for one scan. It
// never checks out a repository, executes hooks or installs dependencies.
type HistoryPack struct{dir,git,limitTool,repository string; allowed map[string]bool}

func (p *HistoryPack) Close() error {return os.RemoveAll(p.dir)}
func (p *HistoryPack) command(ctx context.Context,out io.Writer,args ...string) error {
 argv:=append([]string{"--fsize=268435456","--as=1073741824","--nofile=256","--cpu=90","--",p.git,"-c","core.hooksPath=/dev/null","-c","core.attributesFile=/dev/null","-c","http.followRedirects=false","-c","http.proxy=","-c","fetch.unpackLimit=1","-c","gc.auto=0","-c","maintenance.auto=false"},args...)
 cmd:=exec.CommandContext(ctx,p.limitTool,argv...)
 cmd.Dir=p.dir
 cmd.Env=[]string{"PATH=/usr/bin:/bin:/usr/local/bin","HOME="+p.dir,"GIT_CONFIG_NOSYSTEM=1","GIT_CONFIG_GLOBAL=/dev/null","GIT_ATTR_NOSYSTEM=1","GIT_TERMINAL_PROMPT=0","GIT_ALLOW_PROTOCOL=https","GIT_PROTOCOL_FROM_USER=0","GIT_LFS_SKIP_SMUDGE=1","LC_ALL=C"}
 cmd.SysProcAttr=&syscall.SysProcAttr{Setpgid:true}
 cmd.Cancel=func()error{if cmd.Process==nil{return os.ErrProcessDone};return syscall.Kill(-cmd.Process.Pid,syscall.SIGKILL)}
 cmd.WaitDelay=3*time.Second
 cmd.Stdout=out;cmd.Stderr=io.Discard
 return cmd.Run()
}

// OpenHistoryPack fetches a pinned public GitHub commit and its bounded
// ancestry in one pack transfer. Caller may fall back to approved HTTPS
// archives on any error. Git is used only as an object reader.
func OpenHistoryPack(parent context.Context,r Request,limit int)(p *HistoryPack,commits []string,complete bool,err error){
 owner,repo,e:=validate(r)
 if e!=nil||!shaRE.MatchString(r.Commit)||limit<1||limit>32{return nil,nil,false,errors.New("invalid history pack request")}
 git,e:=exec.LookPath("git");if e!=nil||!filepath.IsAbs(git){return nil,nil,false,errors.New("trusted Git unavailable")}
 pl,e:=exec.LookPath("prlimit");if e!=nil||!filepath.IsAbs(pl){return nil,nil,false,errors.New("bounded Git unavailable")}
 dir,e:=os.MkdirTemp("","depscope-history-pack-");if e!=nil{return nil,nil,false,e}
 pack:=&HistoryPack{dir:dir,git:git,limitTool:pl,repository:"https://github.com/"+owner+"/"+repo,allowed:map[string]bool{}}
 defer func(){if err!=nil{_ = pack.Close()}}()
 ctx,cancel:=context.WithTimeout(parent,45*time.Second);defer cancel()
 bad:=errors.New("bounded history pack unavailable")
 if pack.command(ctx,io.Discard,"init","--bare","--template=",".")!=nil{return nil,nil,false,bad}
 root:=strings.ToLower(r.Commit)
 if pack.command(ctx,io.Discard,"fetch","--no-tags","--no-recurse-submodules","--no-auto-gc","--depth="+strconv.Itoa(limit+2),pack.repository+".git",root)!=nil{return nil,nil,false,bad}
 var b bytes.Buffer
 if pack.command(ctx,&b,"rev-parse","FETCH_HEAD")!=nil||strings.TrimSpace(b.String())!=root{return nil,nil,false,bad}
 b.Reset()
 if pack.command(ctx,&b,"rev-list","--topo-order","--max-count="+strconv.Itoa(limit+2),root)!=nil||b.Len()>4096{return nil,nil,false,bad}
 list:=strings.Fields(b.String());if len(list)==0||list[0]!=root{return nil,nil,false,bad}
 complete=len(list)<=limit+1
 if _,e:=os.Stat(filepath.Join(dir,"shallow"));e==nil||!os.IsNotExist(e){complete=false}
 if len(list)>limit+1{list=list[:limit+1]}
 for _,sha:=range list{if !shaRE.MatchString(sha)||pack.allowed[sha]{return nil,nil,false,bad};pack.allowed[sha]=true}
 return pack,list[1:],complete,nil
}

// Snapshot reads only an explicitly selected commit from the private pack.
// The standard ZIP guard applies unchanged, including path/type/size limits.
// Git archive can honor export-ignore attributes. Decline such snapshots
// rather than silently treating omitted secret-bearing files as assessed.
func(p *HistoryPack) Snapshot(ctx context.Context,sha string)(*Workspace,error){
 if !p.allowed[sha]{return nil,errors.New("history commit not selected")}
 // Bounded file instead of unbounded in-memory tree output.
 f,e:=os.CreateTemp(p.dir,"tree-");if e!=nil{return nil,e};name:=f.Name();defer os.Remove(name)
 e=p.command(ctx,f,"ls-tree","-r","-z","--name-only",sha);ce:=f.Close();if e!=nil||ce!=nil{return nil,errors.New("history tree unavailable")}
 stat,e:=os.Stat(name);if e!=nil||stat.Size()>maxArchive{return nil,errors.New("history tree exceeds limit")}
 raw,e:=os.ReadFile(name);if e!=nil{return nil,e}
 paths:=strings.Split(string(raw),"\x00")
 if len(paths)>maxEntries+1{return nil,errors.New("history tree exceeds entry limit")}
 for _,path:=range paths{if path!=""&&(!safePath(path)||filepath.Base(path)==".gitattributes"){return nil,errors.New("history tree requires archive fallback")}}
 a,e:=os.CreateTemp(p.dir,"archive-");if e!=nil{return nil,e};archive:=a.Name();defer os.Remove(archive)
 e=p.command(ctx,a,"archive","--format=zip","--prefix=snapshot/",sha);ce=a.Close();if e!=nil||ce!=nil{return nil,errors.New("history archive unavailable")}
 in,e:=os.Open(archive);if e!=nil{return nil,e};defer in.Close()
 return prepare(ctx,in,Summary{Source:"github",Repository:p.repository,Commit:sha},true)
}
