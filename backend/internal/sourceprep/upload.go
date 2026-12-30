package sourceprep

import (
 "archive/zip"
 "bytes"
 "errors"
 "os"
 "strings"
)

const MaxUpload = 8 << 20

// ValidateUpload inspects bounded archive metadata without inflating files.
// ZIP() independently validates paths and actual decompressed bytes in the worker.
func ValidateUpload(raw []byte) error {
 invalid:=errors.New("invalid or unsupported ZIP archive")
 if len(raw)==0||len(raw)>MaxUpload{return invalid}
 z,e:=zip.NewReader(bytes.NewReader(raw),int64(len(raw)))
 if e!=nil||len(z.File)==0||len(z.File)>maxEntries{return invalid}
 seen:=map[string]string{}; explicit:=map[string]bool{}; files:=map[string]bool{}; dirs:=map[string]bool{}
 var total uint64; regular:=0
 for _,f:=range z.File{
  n:=strings.TrimSuffix(f.Name,"/");dir:=f.FileInfo().IsDir()
  if !safePath(n)||explicit[n]||f.Flags&1!=0||(f.Method!=zip.Store&&f.Method!=zip.Deflate)||(f.Mode().Type()!=0&&f.Mode().Type()!=os.ModeDir){return invalid}
  explicit[n]=true
  parts:=strings.Split(n,"/")
  for i:=1;i<=len(parts);i++{
   p:=strings.Join(parts[:i],"/");k:=strings.ToLower(p)
   if v,ok:=seen[k];ok&&v!=p{return invalid};seen[k]=p
   if i<len(parts)||dir{if files[k]{return invalid};dirs[k]=true}else{if dirs[k]{return invalid};files[k]=true}
  }
  if dir{if f.UncompressedSize64!=0{return invalid};continue}
  if f.UncompressedSize64>uint64(maxFile)||f.UncompressedSize64>uint64(maxExpanded)-total{return invalid}
  total+=f.UncompressedSize64;regular++
 }
 if regular==0{return invalid};return nil
}
