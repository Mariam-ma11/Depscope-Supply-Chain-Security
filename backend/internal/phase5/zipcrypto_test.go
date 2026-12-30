package phase5
import("bytes";"testing")
func TestZIPAuthenticatedEncryption(t *testing.T){
 k:=bytes.Repeat([]byte{1},32);raw:=[]byte("private ZIP contents")
 a,e:=sealZIP(k,"scan","owner","digest",raw);if e!=nil{t.Fatal(e)}
 b,e:=sealZIP(k,"scan","owner","digest",raw);if e!=nil||bytes.Equal(a,b)||bytes.Contains(a,raw){t.Fatal("nonrandom or plaintext ciphertext")}
 got,e:=openZIP(k,"scan","owner","digest",a);if e!=nil||!bytes.Equal(got,raw){t.Fatal("roundtrip")}
 for _,v:=range []struct{k []byte;s,o,d string}{{nil,"scan","owner","digest"},{bytes.Repeat([]byte{2},32),"scan","owner","digest"},{k,"other","owner","digest"},{k,"scan","other","digest"},{k,"scan","owner","other"}}{if _,e:=openZIP(v.k,v.s,v.o,v.d,a);e==nil{t.Fatal("binding or key not verified")}}
 a[len(a)-1]^=1;if _,e:=openZIP(k,"scan","owner","digest",a);e==nil{t.Fatal("tamper accepted")}
}
