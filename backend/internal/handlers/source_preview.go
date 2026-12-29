package handlers

import (
 "context"
 "net/http"
 "time"
 "github.com/gin-gonic/gin"
 "scanova/backend/internal/api"
 "scanova/backend/internal/sourceprep"
)

// Preview is opt-in, development-only and authenticated by the existing router.
// It never starts a scan or stores an uploaded project. T02 will supply worker isolation.
var sourceSlots=make(chan struct{},2)
func sourceSlot(c *gin.Context)(func(),bool){
 select{case sourceSlots<-struct{}{}:return func(){<-sourceSlots},true;default:
  api.Failure(c,http.StatusTooManyRequests,"SOURCE_BUSY","Source preview capacity reached; try later")
  return nil,false
 }
}
func finishSource(c *gin.Context,w *sourceprep.Workspace,e error){
 if e!=nil{api.Failure(c,http.StatusUnprocessableEntity,"SOURCE_PREPARATION_FAILED",e.Error());return}
 s:=w.Summary
 if w.Close()!=nil{api.Failure(c,http.StatusInternalServerError,"SOURCE_CLEANUP_FAILED","Temporary source cleanup failed");return}
 c.JSON(http.StatusOK,gin.H{"source":s,"scan_queued":false,"notice":"Source preparation only; no project code or scanners executed"})
}
func (h *Handler) PreviewGitHub(c *gin.Context){
 var r sourceprep.Request
 if e:=readJSON(c,&r,false);e!=nil{invalid(c,e.Error());return}
 release,ok:=sourceSlot(c);if !ok{return};defer release()
 ctx,cancel:=context.WithTimeout(c.Request.Context(),25*time.Second);defer cancel()
 w,e:=sourceprep.New().GitHub(ctx,r,"")
 finishSource(c,w,e)
}
func (h *Handler) PreviewZIP(c *gin.Context){
 if c.GetHeader("Content-Type")!="application/zip"||c.GetHeader("X-DEPSCOPE-Authorized")!="yes"{invalid(c,"application/zip and explicit authorization required");return}
 release,ok:=sourceSlot(c);if !ok{return};defer release()
 c.Request.Body=http.MaxBytesReader(c.Writer,c.Request.Body,50<<20)
 ctx,cancel:=context.WithTimeout(c.Request.Context(),25*time.Second);defer cancel()
 w,e:=sourceprep.ZIP(ctx,c.Request.Body,true)
 finishSource(c,w,e)
}
