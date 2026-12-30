package phase5

import (
 "crypto/aes"
 "crypto/cipher"
 "crypto/rand"
 "errors"
 "io"
)
var ErrZIPKey=errors.New("ZIP encryption is not configured")
func zipAEAD(key []byte)(cipher.AEAD,error){
 if len(key)!=32{return nil,ErrZIPKey};b,e:=aes.NewCipher(key);if e!=nil{return nil,e};return cipher.NewGCM(b)
}
func zipAAD(scan,owner,digest string)[]byte{return []byte("depscope-zip-v1:"+scan+":"+owner+":"+digest)}
func sealZIP(key []byte,scan,owner,digest string,raw []byte)([]byte,error){
 a,e:=zipAEAD(key);if e!=nil{return nil,e};nonce:=make([]byte,a.NonceSize());if _,e=io.ReadFull(rand.Reader,nonce);e!=nil{return nil,e};return a.Seal(nonce,nonce,raw,zipAAD(scan,owner,digest)),nil
}
func openZIP(key []byte,scan,owner,digest string,sealed []byte)([]byte,error){
 a,e:=zipAEAD(key);if e!=nil{return nil,e};n:=a.NonceSize();if len(sealed)<n+a.Overhead(){return nil,ErrConflict};raw,e:=a.Open(nil,sealed[:n],sealed[n:],zipAAD(scan,owner,digest));if e!=nil{return nil,ErrConflict};return raw,nil
}
