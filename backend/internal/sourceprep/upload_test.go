package sourceprep
import("archive/zip";"bytes";"os";"testing")
func TestZIPUploadMetadata(t *testing.T){
 build:=func(names []string,symlink bool)[]byte{
  var b bytes.Buffer;w:=zip.NewWriter(&b)
  for _,n:=range names{h:=&zip.FileHeader{Name:n,Method:zip.Deflate};if symlink{h.SetMode(os.ModeSymlink|0777)};f,e:=w.CreateHeader(h);if e!=nil{t.Fatal(e)};if _,e=f.Write([]byte("fixture"));e!=nil{t.Fatal(e)}}
  if e:=w.Close();e!=nil{t.Fatal(e)};return b.Bytes()
 }
 for _,test:=range []struct{name string;paths []string;link,valid bool}{
  {"valid",[]string{"src/package.json","src/a.js"},false,true},
  {"traversal",[]string{"../outside"},false,false},
  {"absolute",[]string{"/outside"},false,false},
  {"git",[]string{".git/config"},false,false},
  {"symlink",[]string{"file"},true,false},
  {"duplicate",[]string{"file","file"},false,false},
  {"case",[]string{"ABC/a","abc/b"},false,false},
  {"file-parent",[]string{"folder","folder/file"},false,false},
 }{t.Run(test.name,func(t *testing.T){if (ValidateUpload(build(test.paths,test.link))==nil)!=test.valid{t.Fatal("metadata admission mismatch")}})}
 if ValidateUpload([]byte("not zip"))==nil||ValidateUpload(make([]byte,MaxUpload+1))==nil{t.Fatal("invalid data accepted")}
}
