//go:build !linux

package sourceprep
import("context";"errors")
type HistoryPack struct{}
func OpenHistoryPack(context.Context,Request,int)(*HistoryPack,[]string,bool,error){return nil,nil,false,errors.New("bounded Git history pack unavailable")}
func(*HistoryPack)Snapshot(context.Context,string)(*Workspace,error){return nil,errors.New("bounded Git unavailable")}
func(*HistoryPack)Close()error{return nil}
