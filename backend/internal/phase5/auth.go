// Package phase5 adds invite-only user access and a persistent isolated scan queue
// to the original API. The HTTP process never needs Docker access.
package phase5

import (
 "context"
 "crypto/rand"
 "crypto/sha256"
 "encoding/hex"
 "errors"
 "net/mail"
 "os"
 "strings"
 "time"

 "gorm.io/gorm"
 "scanova/backend/internal/validation"
)

var ErrNotFound=errors.New("resource not found")
var ErrConflict=errors.New("invalid state or conflicting request")
var ErrCapacity=errors.New("scan queue capacity reached")
var ErrUnauthorized=errors.New("invalid or expired access credential")
var ErrLease=errors.New("worker lease lost")
var ErrCancelled=errors.New("scan cancelled")
var ErrInvalid=errors.New("invalid input")

type Store struct{ DB *gorm.DB; zipKey []byte }
func New(db *gorm.DB)*Store{key,_:=hex.DecodeString(os.Getenv("DEPSCOPE_ZIP_KEY"));return &Store{DB:db,zipKey:key}}

type Identity struct{ UserID string `json:"id"`; CredentialID string `json:"-"` }
func digestToken(token string)([]byte,error){
 if !strings.HasPrefix(token,"dsp5_")||len(token)!=69{return nil,ErrUnauthorized}
 if _,e:=hex.DecodeString(token[5:]);e!=nil{return nil,ErrUnauthorized}
 d:=sha256.Sum256([]byte(token));return d[:],nil
}
// Issue is operator-only. No HTTP signup or plaintext credential persistence.
func(s *Store)Issue(ctx context.Context,email string,ttl time.Duration)(string,string,error){
 email=strings.ToLower(strings.TrimSpace(email))
 parsed,e:=mail.ParseAddress(email)
 if e!=nil||parsed.Address!=email||len(email)>320||ttl<time.Minute||ttl>7*24*time.Hour{return "","",ErrInvalid}
 var b [32]byte;if _,e=rand.Read(b[:]);e!=nil{return "","",e};token:="dsp5_"+hex.EncodeToString(b[:]);digest,_:=digestToken(token)
 var user string
 e=s.DB.WithContext(ctx).Transaction(func(tx *gorm.DB)error{
  if e:=tx.Exec("INSERT INTO users(email) VALUES (?) ON CONFLICT (lower(email)) DO NOTHING",email).Error;e!=nil{return e}
  if e:=tx.Raw("SELECT id FROM users WHERE lower(email)=?",email).Scan(&user).Error;e!=nil{return e}
  if !validation.UUID(user){return ErrInvalid}
  return tx.Exec("INSERT INTO phase5_credentials(user_id,digest,expires_at) VALUES (?,?,now()+(? * interval '1 second'))",user,digest,int64(ttl/time.Second)).Error
 })
 if e!=nil{return "","",e};return token,user,nil
}
func(s *Store)Authenticate(ctx context.Context,token string)(Identity,error){
 d,e:=digestToken(token);if e!=nil{return Identity{},e}
 var id Identity
 q:=s.DB.WithContext(ctx).Raw("SELECT user_id,id AS credential_id FROM phase5_credentials WHERE digest=? AND revoked_at IS NULL AND expires_at>now()",d).Scan(&id)
 if q.Error!=nil{return Identity{},q.Error}
 if q.RowsAffected!=1||!validation.UUID(id.UserID)||!validation.UUID(id.CredentialID){return Identity{},ErrUnauthorized}
 return id,nil
}
func(s *Store)Revoke(ctx context.Context,id Identity)error{
 if !validation.UUID(id.UserID)||!validation.UUID(id.CredentialID){return ErrInvalid}
 return s.DB.WithContext(ctx).Exec("UPDATE phase5_credentials SET revoked_at=now() WHERE id=? AND user_id=? AND revoked_at IS NULL",id.CredentialID,id.UserID).Error
}
func(s *Store)RevokeUser(ctx context.Context,user string)error{
 if !validation.UUID(user){return ErrInvalid}
 return s.DB.WithContext(ctx).Exec("UPDATE phase5_credentials SET revoked_at=now() WHERE user_id=? AND revoked_at IS NULL",user).Error
}
