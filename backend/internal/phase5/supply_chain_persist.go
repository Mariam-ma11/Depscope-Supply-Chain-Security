package phase5
import("context";"gorm.io/gorm")
func(s *Store)persistPaths(ctx context.Context,j Job,payload string)error{
 return s.DB.WithContext(ctx).Transaction(func(tx *gorm.DB)error{
   cur,e:=leased(tx,j);if e!=nil{return e};if cur.CancelRequestedAt!=nil{return ErrCancelled}
   return tx.Exec("INSERT INTO scan_dependency_paths(scan_id,payload) VALUES (?,CAST(? AS jsonb)) ON CONFLICT(scan_id) DO NOTHING",j.ScanID,payload).Error
 })
}
func(s *Store)recordTool(ctx context.Context,j Job,kind,version string)error{
 return s.DB.WithContext(ctx).Transaction(func(tx *gorm.DB)error{
  cur,e:=leased(tx,j);if e!=nil{return e};if cur.CancelRequestedAt!=nil{return ErrCancelled}
  var v *string;if version!=""{v=&version}
  q:=tx.Exec("UPDATE scan_tasks SET tool_name=?,tool_version=? WHERE scan_id=? AND scanner_type=? AND status='running'",taskName(kind),v,j.ScanID,kind)
  if q.Error!=nil{return q.Error};if q.RowsAffected!=1{return ErrConflict};return nil
 })
}
