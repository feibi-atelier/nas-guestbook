package api

import (
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
)

// Optional user-uploaded theme media (video or image). Stored in the data
// directory, never bundled with the image, so artwork stays on the NAS.
var themeExts = map[string]string{
	".mp4": "video/mp4", ".webm": "video/webm",
	".jpg": "image/jpeg", ".jpeg": "image/jpeg", ".png": "image/png", ".webp": "image/webp",
}

func (a *App) themePath() (string, string, bool) {
	for ext, mime := range themeExts {
		p := filepath.Join(a.Cfg.DataDir, "theme"+ext)
		if st, err := os.Stat(p); err == nil && st.Size() > 0 {
			return p, mime, true
		}
	}
	return "", "", false
}

func (a *App) themeInfo(w http.ResponseWriter, r *http.Request) {
	p, mime, ok := a.themePath()
	if !ok {
		writeJSON(w, map[string]any{"present": false})
		return
	}
	st, _ := os.Stat(p)
	writeJSON(w, map[string]any{"present": true, "mime": mime, "bytes": st.Size(),
		"video": strings.HasPrefix(mime, "video/")})
}

func (a *App) themeMedia(w http.ResponseWriter, r *http.Request) {
	p, mime, ok := a.themePath()
	if !ok {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", mime)
	w.Header().Set("Cache-Control", "no-cache")
	http.ServeFile(w, r, p)
}

func (a *App) themeUpload(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 32<<20) // 32 MB cap
	file, header, err := r.FormFile("file")
	if err != nil {
		http.Error(w, "请选择文件（最大 32MB）", http.StatusBadRequest)
		return
	}
	defer file.Close()
	ext := strings.ToLower(filepath.Ext(header.Filename))
	if _, ok := themeExts[ext]; !ok {
		http.Error(w, "只支持 mp4/webm 视频或 jpg/png/webp 图片", http.StatusBadRequest)
		return
	}
	tmp := filepath.Join(a.Cfg.DataDir, "theme-upload.tmp")
	out, err := os.Create(tmp)
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	if _, err := io.Copy(out, file); err != nil {
		out.Close()
		os.Remove(tmp)
		http.Error(w, err.Error(), 500)
		return
	}
	out.Close()
	for e := range themeExts {
		os.Remove(filepath.Join(a.Cfg.DataDir, "theme"+e))
	}
	if err := os.Rename(tmp, filepath.Join(a.Cfg.DataDir, "theme"+ext)); err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	writeJSON(w, map[string]any{"ok": true})
}

func (a *App) themeDelete(w http.ResponseWriter, r *http.Request) {
	for e := range themeExts {
		os.Remove(filepath.Join(a.Cfg.DataDir, "theme"+e))
	}
	writeJSON(w, map[string]any{"ok": true})
}
