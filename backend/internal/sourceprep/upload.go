package sourceprep

import (
	"archive/zip"
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"strings"
	"time"
	"unicode/utf8"
)

const MaxUpload = 8 << 20
const maxUploadDepth = 64

// UploadError contains only fixed public messages. Never include archive paths,
// credentials, decompressor errors or any user-provided content.
type UploadError struct {
	Code string
	Message string
}
func (e *UploadError) Error() string { return e.Message }
func rejectUpload(code, message string) error { return &UploadError{Code:code, Message:message} }

// ValidateUpload is used by tests and trusted callers without a request context.
func ValidateUpload(raw []byte) error { return ValidateUploadContext(context.Background(),raw) }

// ValidateUploadContext validates declarations first, then streams every regular
// entry to io.Discard. No user files are extracted or executed by the API.
// The worker separately verifies archive hash, path safety and actual bytes.
func ValidateUploadContext(parent context.Context, raw []byte) error {
	ctx,cancel:=context.WithTimeout(parent,15*time.Second)
	defer cancel()
	if len(raw)==0 { return rejectUpload("ZIP_EMPTY","Choose a non-empty ZIP containing project files.") }
	if len(raw)>MaxUpload { return rejectUpload("ZIP_TOO_LARGE","ZIP exceeds 8 MiB compressed. Remove generated dependencies or reduce the archive.") }
	z,e:=zip.NewReader(bytes.NewReader(raw),int64(len(raw)))
	if errors.Is(e,zip.ErrInsecurePath) { return rejectUpload("ZIP_UNSAFE_PATH","ZIP contains an unsafe path. Remove absolute paths, parent traversal, backslashes and .git entries.") }
	if e!=nil { return rejectUpload("ZIP_INVALID","ZIP is unreadable or corrupt. Create a new standard ZIP archive.") }
	if len(z.File)==0 { return rejectUpload("ZIP_EMPTY","ZIP contains no regular project files.") }
	if len(z.File)>maxEntries { return rejectUpload("ZIP_ENTRY_LIMIT","ZIP exceeds 20,000 entries. Remove generated files or split the project.") }
	seen:=map[string]string{}; explicit:=map[string]bool{}; files:=map[string]bool{}; dirs:=map[string]bool{}
	var total uint64; regular:=0
	for _,f:=range z.File {
		if ctx.Err()!=nil { return rejectUpload("ZIP_VALIDATION_TIMEOUT","ZIP validation exceeded its time limit. Reduce the archive and retry.") }
		n:=strings.TrimSuffix(f.Name,"/");dir:=f.FileInfo().IsDir()
		if !utf8.ValidString(n)||!safePath(n) { return rejectUpload("ZIP_UNSAFE_PATH","ZIP contains an unsafe path. Remove absolute paths, parent traversal, backslashes and .git entries.") }
		if f.Mode().Type()!=0&&f.Mode().Type()!=os.ModeDir { return rejectUpload("ZIP_SPECIAL_FILE","ZIP contains a symbolic link or special file. Include regular files and directories only.") }
		if f.Flags&1!=0||(f.Method!=zip.Store&&f.Method!=zip.Deflate) { return rejectUpload("ZIP_UNSUPPORTED","ZIP is encrypted or uses unsupported compression. Create an unencrypted standard ZIP.") }
		if explicit[n] { return rejectUpload("ZIP_PATH_CONFLICT","ZIP contains duplicate or conflicting paths. Recreate it from a clean project directory.") }
		explicit[n]=true
		parts:=strings.Split(n,"/")
		if len(parts)>maxUploadDepth { return rejectUpload("ZIP_PATH_DEPTH","ZIP contains paths nested more than 64 levels. Reduce directory depth.") }
		for i:=1;i<=len(parts);i++ {
			p:=strings.Join(parts[:i],"/");k:=strings.ToLower(p)
			if v,ok:=seen[k];ok&&v!=p { return rejectUpload("ZIP_PATH_CONFLICT","ZIP contains duplicate or conflicting paths. Recreate it from a clean project directory.") }
			seen[k]=p
			if len(seen)>maxEntries { return rejectUpload("ZIP_ENTRY_LIMIT","ZIP exceeds 20,000 files and directories, including parent directories. Remove generated files.") }
			if i<len(parts)||dir {
				if files[k] { return rejectUpload("ZIP_PATH_CONFLICT","ZIP contains duplicate or conflicting paths. Recreate it from a clean project directory.") }
				dirs[k]=true
			}else{
				if dirs[k] { return rejectUpload("ZIP_PATH_CONFLICT","ZIP contains duplicate or conflicting paths. Recreate it from a clean project directory.") }
				files[k]=true
			}
		}
		if dir {
			if f.UncompressedSize64!=0 { return rejectUpload("ZIP_INVALID","ZIP is unreadable or corrupt. Create a new standard ZIP archive.") }
			continue
		}
		if f.UncompressedSize64>uint64(maxFile) { return rejectUpload("ZIP_FILE_LIMIT","A ZIP entry expands beyond 25 MiB. Remove large files from the archive.") }
		if f.UncompressedSize64>uint64(maxExpanded)-total { return rejectUpload("ZIP_EXPANDED_LIMIT","ZIP expands beyond 250 MiB. Remove generated files or split the project.") }
		total+=f.UncompressedSize64;regular++
	}
	if regular==0 { return rejectUpload("ZIP_EMPTY","ZIP contains no regular project files.") }
	var actual int64
	for _,f:=range z.File {
		if ctx.Err()!=nil { return rejectUpload("ZIP_VALIDATION_TIMEOUT","ZIP validation exceeded its time limit. Reduce the archive and retry.") }
		if f.FileInfo().IsDir(){continue}
		in,e:=f.Open()
		if e!=nil { return rejectUpload("ZIP_INVALID","ZIP is unreadable or corrupt. Create a new standard ZIP archive.") }
		limit:=maxFile;if remaining:=maxExpanded-actual;remaining<limit{limit=remaining}
		count,e:=io.Copy(io.Discard,io.LimitReader(ctxReader{ctx,in},limit+1))
		closeErr:=in.Close()
		if ctx.Err()!=nil { return rejectUpload("ZIP_VALIDATION_TIMEOUT","ZIP validation exceeded its time limit. Reduce the archive and retry.") }
		if count>maxFile { return rejectUpload("ZIP_FILE_LIMIT","A ZIP entry expands beyond 25 MiB. Remove large files from the archive.") }
		if count>maxExpanded-actual { return rejectUpload("ZIP_EXPANDED_LIMIT","ZIP expands beyond 250 MiB. Remove generated files or split the project.") }
		if e!=nil||closeErr!=nil||uint64(count)!=f.UncompressedSize64 { return rejectUpload("ZIP_INVALID","ZIP entry size or checksum is invalid. Recreate the archive from trusted files.") }
		actual+=count
	}
	return nil
}
