package sourceprep

import (
 "archive/zip"
 "bytes"
 "context"
 "encoding/binary"
 "errors"
 "fmt"
 "os"
 "testing"
)

func TestUploadBoundariesAndActualBytes(t *testing.T) {
 mk:=func(name string,mode os.FileMode,raw []byte)[]byte{
  t.Helper();var b bytes.Buffer;w:=zip.NewWriter(&b)
  h:=&zip.FileHeader{Name:name,Method:zip.Deflate};h.SetMode(mode)
  f,e:=w.CreateHeader(h);if e!=nil{t.Fatal(e)}
  if _,e=f.Write(raw);e!=nil{t.Fatal(e)};if e=w.Close();e!=nil{t.Fatal(e)}
  return b.Bytes()
 }
 want:=func(raw []byte,code string){t.Helper();err:=ValidateUpload(raw);var u *UploadError;if !errors.As(err,&u)||u.Code!=code{t.Fatalf("want %s, got %v",code,err)}}
 want(mk("../outside",0600,[]byte("test")),"ZIP_UNSAFE_PATH")
 want(mk("link",os.ModeSymlink|0777,[]byte("target")),"ZIP_SPECIAL_FILE")
 want(mk("device",os.ModeDevice|0600,[]byte("x")),"ZIP_SPECIAL_FILE")
 want(make([]byte,MaxUpload+1),"ZIP_TOO_LARGE")
 want(mk("compressible",0600,make([]byte,maxFile+1)),"ZIP_FILE_LIMIT")
 // Forge a smaller advertised uncompressed length. Admission still checks actual
 // bytes and CRC before queuing, and never writes extracted content to disk.
 forged:=mk("corrupt",0600,make([]byte,4096))
 central:=bytes.Index(forged,[]byte{0x50,0x4b,0x01,0x02});if central<0{t.Fatal("missing directory")}
 binary.LittleEndian.PutUint32(forged[central+24:central+28],1)
 want(forged,"ZIP_INVALID")
 valid:=mk("src/main.js",0600,[]byte("test fixture"))
 if e:=ValidateUpload(valid);e!=nil{t.Fatal(e)}
 ctx,cancel:=context.WithCancel(context.Background());cancel()
 var timeout *UploadError
 if e:=ValidateUploadContext(ctx,valid);!errors.As(e,&timeout)||timeout.Code!="ZIP_VALIDATION_TIMEOUT"{t.Fatal("cancellation was not enforced",e)}
 // Actual aggregate limit is checked before decompressing. Raw empty entries
 // with deliberately oversized aggregate declarations are an adversarial fixture.
 var b bytes.Buffer;w:=zip.NewWriter(&b)
 for i:=0;i<11;i++{h:=&zip.FileHeader{Name:fmt.Sprintf("f%d",i),Method:zip.Store,UncompressedSize64:uint64(maxFile),UncompressedSize:uint32(maxFile)};if _,e:=w.CreateRaw(h);e!=nil{t.Fatal(e)}}
 if e:=w.Close();e!=nil{t.Fatal(e)};want(b.Bytes(),"ZIP_EXPANDED_LIMIT")
 b.Reset();w=zip.NewWriter(&b)
 for i:=0;i<=maxEntries;i++{if _,e:=w.Create(fmt.Sprintf("d%d/",i));e!=nil{t.Fatal(e)}}
 if e:=w.Close();e!=nil{t.Fatal(e)};want(b.Bytes(),"ZIP_ENTRY_LIMIT")
}
