// Package sourceprep acquires inert project files, never runs project code.
// T01 is independently usable by a future isolated worker; it is not a scanner.
package sourceprep

import (
 "archive/zip"
 "context"
 "crypto/sha256"
 "encoding/hex"
 "encoding/json"
 "errors"
 "fmt"
 "io"
 "net/http"
 "net/url"
 "os"
 "path"
 "path/filepath"
 "regexp"
 "sort"
 "strings"
 "time"
)

const maxArchive int64 = 50 << 20
const maxExpanded int64 = 250 << 20
const maxFile int64 = 25 << 20
const maxEntries = 20000

type Request struct {
 Repository string `json:"repository_url"`
 Branch string `json:"branch,omitempty"`
 Commit string `json:"commit,omitempty"`
 Authorized bool `json:"authorized"`
}
type Summary struct {
 Source string `json:"source"`
 Repository string `json:"repository_url,omitempty"`
 Branch string `json:"branch,omitempty"`
 Commit string `json:"commit,omitempty"`
 ArchiveSHA256 string `json:"archive_sha256"`
 Files int `json:"files"`
 ExpandedBytes int64 `json:"expanded_bytes"`
 Ecosystems []string `json:"ecosystems"`
 Languages []string `json:"languages"`
 Manifests []string `json:"manifests"`
 ManifestCount int `json:"manifest_count"`
 ContainerFiles int `json:"container_files"`
}
// The caller owns Close. Do not expose the filesystem path over HTTP.
type Workspace struct { Root string; Summary Summary; dir string }
func (w *Workspace) Close() error { return os.RemoveAll(w.dir) }
type Acquirer struct { transport http.RoundTripper }
func New() *Acquirer {
 return &Acquirer{transport:&http.Transport{
  Proxy:nil, TLSHandshakeTimeout:10*time.Second, ResponseHeaderTimeout:20*time.Second,
  MaxIdleConns:4, IdleConnTimeout:30*time.Second,
 }}
}
var ownerRE=regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]{0,38})$`)
var repoRE=regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,99}$`)
var branchRE=regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_./-]{0,199}$`)
var shaRE=regexp.MustCompile(`^[a-fA-F0-9]{40}$`)
func validate(r Request)(string,string,error) {
 if !r.Authorized {return "","",errors.New("confirm permission to inspect this source")}
 u,e:=url.Parse(r.Repository)
 if e!=nil || u.Scheme!="https" || !strings.EqualFold(u.Host,"github.com") || u.User!=nil || u.RawQuery!="" || u.ForceQuery || u.Fragment!="" || u.Opaque!="" || u.RawPath!="" {return "","",errors.New("use https://github.com/owner/repository")}
 parts:=strings.Split(strings.TrimPrefix(u.Path,"/"),"/")
 if len(parts)!=2 {return "","",errors.New("invalid GitHub repository path")}
 repo:=strings.TrimSuffix(parts[1],".git")
 if !ownerRE.MatchString(parts[0]) || !repoRE.MatchString(repo) || strings.Contains(repo,"..") {return "","",errors.New("invalid GitHub owner or repository")}
 if r.Branch!="" && r.Commit!="" {return "","",errors.New("choose branch or full commit, not both")}
 if r.Branch!="" {
  if !branchRE.MatchString(r.Branch) || strings.Contains(r.Branch,"..") || strings.Contains(r.Branch,"//") || strings.HasSuffix(r.Branch,"/") || strings.HasSuffix(r.Branch,".") {return "","",errors.New("invalid branch")}
  for _,p:=range strings.Split(r.Branch,"/") {if strings.HasPrefix(p,".")||strings.HasSuffix(p,".lock"){return "","",errors.New("invalid branch")}}
 }
 if r.Commit!=""&&!shaRE.MatchString(r.Commit){return "","",errors.New("commit must be a full 40-character SHA")}
 return parts[0],repo,nil
}
func (a *Acquirer) request(ctx context.Context,address,token string)(*http.Response,error){
 req,e:=http.NewRequestWithContext(ctx,http.MethodGet,address,nil);if e!=nil{return nil,errors.New("source request invalid")}
 req.Header.Set("Accept","application/vnd.github+json");req.Header.Set("User-Agent","DEPSCOPE-sourceprep")
 if req.URL.Host=="api.github.com" && token!="" {req.Header.Set("Authorization","Bearer "+token)}
 c:=&http.Client{Transport:a.transport,Timeout:2*time.Minute,CheckRedirect:func(*http.Request,[]*http.Request)error{return http.ErrUseLastResponse}}
 res,e:=c.Do(req);if e!=nil{return nil,errors.New("GitHub download failed or timed out")}
 return res,nil
}
func (a *Acquirer) getJSON(ctx context.Context,address,token string,dst any)error{
 res,e:=a.request(ctx,address,token);if e!=nil{return e};defer res.Body.Close()
 if res.StatusCode!=http.StatusOK{return fmt.Errorf("GitHub metadata unavailable (HTTP %d)",res.StatusCode)}
 b,e:=io.ReadAll(io.LimitReader(res.Body,2<<20+1));if e!=nil||len(b)>2<<20{return errors.New("GitHub metadata exceeds limit or is unreadable")}
 if json.Unmarshal(b,dst)!=nil{return errors.New("invalid GitHub metadata")}
 return nil
}
// GitHub supports a caller-provided, short-lived repository-scoped credential.
// No credential is stored. Public API preview never accepts a private token.
func (a *Acquirer) GitHub(ctx context.Context,r Request,token string)(*Workspace,error){
 owner,repo,e:=validate(r);if e!=nil{return nil,e}
 if len(token)>4096||strings.ContainsAny(token,"\r\n"){return nil,errors.New("invalid GitHub credential")}
 ctx,cancel:=context.WithTimeout(ctx,3*time.Minute);defer cancel()
 base:="https://api.github.com/repos/"+owner+"/"+repo
 ref:=r.Commit
 if ref=="" {
  branch:=r.Branch
  if branch=="" {
   var meta struct{DefaultBranch string `json:"default_branch"`}
   if e=a.getJSON(ctx,base,token,&meta);e!=nil{return nil,e}
   r.Branch=meta.DefaultBranch
   if _,_,e=validate(r);e!=nil||r.Branch==""{return nil,errors.New("unsupported default branch")}
   branch=r.Branch
  }
  // The branch endpoint avoids ambiguous tag/branch resolution.
  var b struct{Commit struct{SHA string `json:"sha"`} `json:"commit"`}
  if e=a.getJSON(ctx,base+"/branches/"+url.PathEscape(branch),token,&b);e!=nil{return nil,e}
  ref=b.Commit.SHA
 } else {
  var c struct{SHA string `json:"sha"`}
  if e=a.getJSON(ctx,base+"/commits/"+ref,token,&c);e!=nil{return nil,e}
  if !strings.EqualFold(c.SHA,ref){return nil,errors.New("resolved commit differs from requested commit")}
 }
 if !shaRE.MatchString(ref){return nil,errors.New("GitHub returned an invalid commit")}
 ref=strings.ToLower(ref)
 res,e:=a.request(ctx,base+"/zipball/"+ref,token);if e!=nil{return nil,e}
 if res.StatusCode==302||res.StatusCode==307||res.StatusCode==303 {
  target,e:=res.Location();res.Body.Close()
  if e!=nil || target.Scheme!="https" || target.Host!="codeload.github.com" || target.User!=nil || target.Fragment!="" || target.Opaque!="" {return nil,errors.New("GitHub archive redirect rejected")}
  p:=strings.Split(strings.TrimPrefix(target.Path,"/"),"/")
  if len(p)!=4||!strings.EqualFold(p[0],owner)||!strings.EqualFold(p[1],repo)||(p[2]!="legacy.zip"&&p[2]!="zip")||!strings.EqualFold(p[3],ref){return nil,errors.New("GitHub archive redirect does not match the selected commit")}
  res,e=a.request(ctx,target.String(),"");if e!=nil{return nil,e}
 }
 defer res.Body.Close()
 if res.StatusCode!=200{return nil,fmt.Errorf("GitHub archive unavailable (HTTP %d)",res.StatusCode)}
 if res.ContentLength>maxArchive{return nil,errors.New("compressed archive exceeds limit")}
 return prepare(ctx,res.Body,Summary{Source:"github",Repository:"https://github.com/"+owner+"/"+repo,Branch:r.Branch,Commit:ref},true)
}
func ZIP(ctx context.Context,r io.Reader,authorized bool)(*Workspace,error){
 if !authorized{return nil,errors.New("confirm permission to inspect this ZIP")}
 return prepare(ctx,r,Summary{Source:"zip"},false)
}
// Read bounds the compressed stream while it is downloaded; declared ZIP sizes
// are independently bounded and actual extracted bytes checked again.
type ctxReader struct{ctx context.Context;r io.Reader}
func (r ctxReader)Read(p []byte)(int,error){if e:=r.ctx.Err();e!=nil{return 0,e};return r.r.Read(p)}
func prepare(ctx context.Context,r io.Reader,s Summary,strip bool)(w *Workspace,err error){
 dir,e:=os.MkdirTemp("","depscope-source-");if e!=nil{return nil,errors.New("cannot create private workspace")}
 defer func(){if err!=nil{_ = os.RemoveAll(dir)}}()
 f,e:=os.OpenFile(filepath.Join(dir,"archive.zip"),os.O_CREATE|os.O_EXCL|os.O_WRONLY,0600);if e!=nil{return nil,errors.New("cannot create archive")}
 h:=sha256.New()
 n,e:=io.Copy(io.MultiWriter(f,h),io.LimitReader(ctxReader{ctx,r},maxArchive+1));closeErr:=f.Close()
 if e!=nil||closeErr!=nil||n>maxArchive{return nil,errors.New("archive unreadable or compressed size limit exceeded")}
 s.ArchiveSHA256=hex.EncodeToString(h.Sum(nil))
 z,e:=zip.OpenReader(filepath.Join(dir,"archive.zip"));if e!=nil{return nil,errors.New("invalid ZIP archive")};defer z.Close()
 root:=filepath.Join(dir,"source");if e=os.Mkdir(root,0700);e!=nil{return nil,errors.New("cannot create workspace")}
 if e=extract(ctx,&z.Reader,root,strip,&s);e!=nil{return nil,e}
 if e=z.Close();e!=nil{return nil,errors.New("cannot close archive")}
 if e=os.Remove(filepath.Join(dir,"archive.zip"));e!=nil{return nil,errors.New("cannot remove temporary archive")}
 return &Workspace{Root:root,Summary:s,dir:dir},nil
}
func safePath(n string)bool{
 if len(n)==0||len(n)>1024||strings.ContainsAny(n,"\\:\x00")||path.Clean(n)!=n||strings.HasPrefix(n,"/"){return false}
 for _,p:=range strings.Split(n,"/"){
  if p==""||p=="."||p==".."||strings.EqualFold(p,".git")||strings.HasSuffix(p,".")||strings.HasSuffix(p," ")||len(p)>255{return false}
  for _,c:=range p{if c<32||c==127{return false}}
  stem:=strings.ToUpper(strings.SplitN(p,".",2)[0]);if stem=="CON"||stem=="PRN"||stem=="AUX"||stem=="NUL"||(len(stem)==4&&(strings.HasPrefix(stem,"COM")||strings.HasPrefix(stem,"LPT"))&&stem[3]>='0'&&stem[3]<='9'){return false}
 }
 return true
}
func extract(ctx context.Context,z *zip.Reader,root string,strip bool,s *Summary)error{
 if len(z.File)==0||len(z.File)>maxEntries{return errors.New("ZIP entry count outside limit")}
 seen:=map[string]string{};files:=map[string]bool{};dirs:=map[string]bool{};explicit:=map[string]bool{}
 ecosystems:=map[string]bool{};languages:=map[string]bool{};outer:=""
 for _,f:=range z.File{
  if ctx.Err()!=nil{return errors.New("source preparation cancelled")}
  n:=strings.TrimSuffix(f.Name,"/")
  if !safePath(n){return errors.New("ZIP contains unsafe path")}
  isDir:=f.FileInfo().IsDir()
  if f.Mode().Type()!=0&&f.Mode().Type()!=os.ModeDir{return errors.New("ZIP contains symbolic link or special file")}
  if strip {
   p:=strings.SplitN(n,"/",2)
   if outer==""{outer=p[0]}
   if p[0]!=outer{return errors.New("GitHub archive has multiple roots")}
   if len(p)==1 {if !isDir{return errors.New("GitHub archive root is not a directory")};continue};n=p[1]
  }
  if explicit[n]{return errors.New("duplicate ZIP path")};explicit[n]=true
  // Also prevent collisions and file-as-parent conflicts on case-insensitive filesystems.
  parts:=strings.Split(n,"/")
  for i:=1;i<=len(parts);i++ {
   p:=strings.Join(parts[:i],"/");k:=strings.ToLower(p)
   if previous,ok:=seen[k];ok&&previous!=p{return errors.New("ZIP contains case-colliding paths")};seen[k]=p
   if i<len(parts)||isDir{if files[k]{return errors.New("ZIP path conflicts with a file")};dirs[k]=true}else{if dirs[k]{return errors.New("ZIP file conflicts with a directory")};files[k]=true}
  }
  dst:=filepath.Join(root,filepath.FromSlash(n))
  if isDir {if e:=os.MkdirAll(dst,0700);e!=nil{return errors.New("cannot create ZIP directory")};continue}
  if f.UncompressedSize64>uint64(maxFile)||f.UncompressedSize64>uint64(maxExpanded-s.ExpandedBytes){return errors.New("expanded ZIP size limit exceeded")}
  if e:=os.MkdirAll(filepath.Dir(dst),0700);e!=nil{return errors.New("cannot create ZIP parent")}
  in,e:=f.Open();if e!=nil{return errors.New("invalid ZIP entry")}
  out,e:=os.OpenFile(dst,os.O_EXCL|os.O_CREATE|os.O_WRONLY,0600);if e!=nil{in.Close();return errors.New("cannot write ZIP entry")}
  allowed:=maxFile;if left:=maxExpanded-s.ExpandedBytes;left<allowed{allowed=left}
  count,e:=io.Copy(out,io.LimitReader(ctxReader{ctx,in},allowed+1));ec:=out.Close();ic:=in.Close()
  if e!=nil||ec!=nil||ic!=nil||count>allowed||uint64(count)!=f.UncompressedSize64{return errors.New("invalid ZIP entry or expanded size limit exceeded")}
  s.ExpandedBytes+=count;s.Files++
  identify(n,s,ecosystems,languages)
 }
 if s.Files==0{return errors.New("archive contains no regular files")}
 s.Ecosystems=keys(ecosystems);s.Languages=keys(languages);sort.Strings(s.Manifests)
 if len(s.Manifests)>200{s.Manifests=s.Manifests[:200]}
 return nil
}
func keys(m map[string]bool)[]string{r:=[]string{};for k:=range m{r=append(r,k)};sort.Strings(r);return r}
func identify(n string,s *Summary,e,l map[string]bool){
 b:=strings.ToLower(path.Base(n));ext:=strings.ToLower(path.Ext(b))
 if v:=map[string]string{".go":"Go",".js":"JavaScript",".jsx":"JavaScript",".ts":"TypeScript",".tsx":"TypeScript",".py":"Python",".java":"Java",".kt":"Kotlin",".rs":"Rust",".rb":"Ruby",".php":"PHP",".cs":"C#",".c":"C",".cpp":"C++",".swift":"Swift"}[ext];v!=""{l[v]=true}
 eco:=map[string]string{"go.mod":"Go","go.sum":"Go","package.json":"npm","package-lock.json":"npm","pnpm-lock.yaml":"npm","yarn.lock":"npm","requirements.txt":"PyPI","pyproject.toml":"PyPI","poetry.lock":"PyPI","pipfile.lock":"PyPI","pom.xml":"Maven","build.gradle":"Gradle","build.gradle.kts":"Gradle","cargo.toml":"Cargo","cargo.lock":"Cargo","gemfile":"RubyGems","gemfile.lock":"RubyGems","composer.json":"Composer","composer.lock":"Composer","packages.lock.json":"NuGet","packages.config":"NuGet"}[b]
 if strings.HasSuffix(b,".csproj"){eco="NuGet"}
 if eco!=""{e[eco]=true;s.ManifestCount++;s.Manifests=append(s.Manifests,n)}
 if b=="dockerfile"||strings.HasPrefix(b,"dockerfile.")||strings.HasSuffix(b,".dockerfile")||b=="compose.yaml"||b=="compose.yml"||b=="docker-compose.yml"||b=="docker-compose.yaml"{s.ContainerFiles++}
}

// OwnedRoot checks that the caller has not substituted a different source path.
// Workspaces are private, process-owned and must not be modified concurrently.
func (w *Workspace) OwnedRoot() (string,error) {
 if w==nil || w.dir=="" || w.Root!=filepath.Join(w.dir,"source"){return "",errors.New("invalid source workspace")}
 base,e:=filepath.EvalSymlinks(w.dir);if e!=nil{return "",errors.New("source workspace missing")}
 root:=filepath.Join(base,"source");info,e:=os.Lstat(root)
 if e!=nil||!info.IsDir()||info.Mode()&os.ModeSymlink!=0{return "",errors.New("invalid source root")}
 return root,nil
}

// Validate checks the same allowlist used by GitHub acquisition without networking.
func Validate(r Request) error { _,_,e:=validate(r);return e }
