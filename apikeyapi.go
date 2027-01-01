// Package apikeyapi:
//
//	keys := apikeyapi.New(apikeyapi.Config{Router: r, Auth: auth, DB: db.DB, Scopes: map[string]string{"/api/notes": "notes"}})
//	err := keys.Init()
//	notes := notesapi.Config{Router: r, Auth: keys.Authenticator(), DB: db.DB}
//
// Routes: GET POST /api/keys, DELETE /api/keys/:id
package apikeyapi

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	authapi "github.com/SORNISITH/auth-api"
	dbtable "github.com/SORNISITH/db-table"
	"github.com/gin-gonic/gin"
)

// Key [Public]: one key of a user.
type Key struct {
	ID        string `json:"id" db:"id,key,size=40"`
	UserID    string `json:"-" db:"user_id,size=191,index"`
	Name      string `json:"name" db:"name,size=100"`
	Hash      string `json:"-" db:"hash,size=64"`
	Scopes    string `json:"scopes" db:"scopes,size=500"`
	ExpiresAt int64  `json:"expires_at" db:"expires_at"`
	CreatedAt int64  `json:"created_at" db:"created_at"`
	Minute    int64  `json:"-" db:"used_minute"` // with Config.Shared: the minute that Used counts
	Used      int64  `json:"-" db:"used_count"`
}

// Config [Public]: settings and dependencies.
type Config struct {
	Router    gin.IRouter           // r, required
	Auth      authapi.Authenticator // auth, required
	DB        *sql.DB               // db.DB, required
	Dialect   string                // "sqlite" (default) | "postgres" | "mysql"
	Table     string                // "nz_api_keys" (default)
	Prefix    string                // "/api/keys" (default)
	Scopes    map[string]string     // {"/api/notes": "notes"}, paths a key can reach
	PerMinute int                   // 60 (default), requests of one key
	Shared    bool                  // true: all servers count PerMinute together, one write for each request
	MaxKeys   int                   // 10 (default), keys of one user
	Logger    *slog.Logger          // slog.Default() (default)
}

// Module [Public]: keys for other programs.
type Module struct {
	config Config
	table  dbtable.Table[Key]
	mu     sync.Mutex
	minute int64
	used   map[string]int
}

// New [Public]: creates the module.
func New(config Config) *Module {
	if config.Dialect == "" {
		config.Dialect = "sqlite"
	}
	if config.Table == "" {
		config.Table = "nz_api_keys"
	}
	if config.Prefix == "" {
		config.Prefix = "/api/keys"
	}
	if config.PerMinute <= 0 {
		config.PerMinute = 60
	}
	if config.MaxKeys <= 0 {
		config.MaxKeys = 10
	}
	if config.Logger == nil {
		config.Logger = slog.Default()
	}
	return &Module{config: config, table: dbtable.Table[Key]{DB: config.DB, Dialect: config.Dialect, Name: config.Table}, used: map[string]int{}}
}

// Init [Public]: creates the table and mounts the routes.
func (m *Module) Init() error {
	if m.config.Router == nil || m.config.Auth == nil || m.config.DB == nil {
		return errors.New("apikey-api: Router, Auth and DB are required")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	if err := m.table.Sync(ctx); err != nil {
		return fmt.Errorf("apikey-api: %w", err)
	}
	// Uses the login of the app, so a key cannot make keys.
	r := m.config.Router.Group(m.config.Prefix, m.config.Auth.RequireAuth())
	r.GET("", m.handleList)
	r.POST("", m.handleAdd)
	r.DELETE("/:id", m.handleDelete)
	return nil
}

// Create [Public]: makes a key, the token is returned only here. Rights: "notes:read", "notes:write".
func (m *Module) Create(ctx context.Context, userID, name string, scopes []string, life time.Duration) (Key, string, error) {
	if userID == "" || name == "" || len(name) > 100 || len(scopes) == 0 {
		return Key{}, "", errors.New("apikey-api: name and scopes are required")
	}
	for _, scope := range scopes {
		area, right, _ := strings.Cut(scope, ":")
		if !m.known(area) || (right != "read" && right != "write") {
			return Key{}, "", fmt.Errorf("apikey-api: unknown scope %q", scope)
		}
	}
	list := strings.Join(scopes, ",")
	if len(list) > 500 {
		return Key{}, "", errors.New("apikey-api: too many scopes")
	}
	old, err := m.table.Find(ctx, "WHERE user_id = ?", userID)
	if err != nil {
		return Key{}, "", err
	}
	if len(old) >= m.config.MaxKeys {
		return Key{}, "", errors.New("apikey-api: too many keys")
	}
	id, secret := rand.Text(), rand.Text()
	key := Key{ID: id, UserID: userID, Name: name, Hash: digest(secret), Scopes: list, CreatedAt: time.Now().UnixMilli()}
	if life > 0 {
		key.ExpiresAt = time.Now().Add(life).UnixMilli()
	}
	if err := m.table.Insert(ctx, key); err != nil {
		return Key{}, "", err
	}
	return key, "nzk_" + id + "_" + secret, nil
}

// Delete [Public]: removes a key of a user.
func (m *Module) Delete(ctx context.Context, userID, id string) error {
	_, err := m.table.Exec(ctx, "DELETE FROM {t} WHERE id = ? AND user_id = ?", id, userID)
	return err
}

// DeleteUser [Public]: removes every key of a user.
func (m *Module) DeleteUser(ctx context.Context, userID string) error {
	_, err := m.table.Exec(ctx, "DELETE FROM {t} WHERE user_id = ?", userID)
	return err
}

// Authenticator [Public]: the login of the app, plus keys on the paths in Scopes.
func (m *Module) Authenticator() authapi.Authenticator { return keyAuth{m} }

// known [Private]: true when a path uses this scope.
func (m *Module) known(area string) bool {
	for _, name := range m.config.Scopes {
		if name == area {
			return true
		}
	}
	return false
}

// scope [Private]: the right a request needs, "" when keys cannot reach it.
func (m *Module) scope(r *http.Request) string {
	best, area := "", ""
	for prefix, name := range m.config.Scopes {
		if (r.URL.Path == prefix || strings.HasPrefix(r.URL.Path, prefix+"/")) && len(prefix) > len(best) {
			best, area = prefix, name
		}
	}
	if area == "" {
		return ""
	}
	if r.Method == http.MethodGet || r.Method == http.MethodHead {
		return area + ":read"
	}
	return area + ":write"
}

// check [Private]: the user of a token, or an HTTP status.
func (m *Module) check(ctx context.Context, token string, r *http.Request) (string, int) {
	id, secret, ok := strings.Cut(strings.TrimPrefix(token, "nzk_"), "_")
	if !ok || !strings.HasPrefix(token, "nzk_") {
		return "", http.StatusUnauthorized
	}
	keys, err := m.table.Find(ctx, "WHERE id = ?", id)
	if err != nil {
		m.config.Logger.Error("apikey-api", "error", err)
		return "", http.StatusInternalServerError
	}
	if len(keys) == 0 || subtle.ConstantTimeCompare([]byte(keys[0].Hash), []byte(digest(secret))) != 1 ||
		keys[0].ExpiresAt > 0 && keys[0].ExpiresAt < time.Now().UnixMilli() {
		return "", http.StatusUnauthorized
	}
	need := m.scope(r)
	if need == "" || !slices.Contains(strings.Split(keys[0].Scopes, ","), need) {
		return "", http.StatusForbidden
	}
	ok, err = m.allow(ctx, id)
	if err != nil {
		m.config.Logger.Error("apikey-api: limit", "error", err)
		return "", http.StatusInternalServerError
	}
	if !ok {
		return "", http.StatusTooManyRequests
	}
	return keys[0].UserID, http.StatusOK
}

// allow [Private]: counts one request of a key.
func (m *Module) allow(ctx context.Context, id string) (bool, error) {
	now := time.Now().Unix() / 60
	if m.config.Shared {
		// One statement, so two servers never count wrong; used_count comes first, MySQL sets from left to right.
		n, err := m.table.Exec(ctx, "UPDATE {t} SET used_count = CASE WHEN used_minute < ? THEN 1 ELSE used_count + 1 END, used_minute = CASE WHEN used_minute < ? THEN ? ELSE used_minute END WHERE id = ? AND (used_minute < ? OR used_count < ?)",
			now, now, now, id, now, m.config.PerMinute)
		return n == 1, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if now != m.minute {
		m.minute, m.used = now, map[string]int{}
	}
	m.used[id]++
	return m.used[id] <= m.config.PerMinute, nil
}

// digest [Private]: the saved form of a secret.
func digest(secret string) string {
	sum := sha256.Sum256([]byte(secret))
	return hex.EncodeToString(sum[:])
}

// result [Private]: the checked key of one request.
type result struct {
	user   string
	status int
}

// keyAuth [Private]: Authenticator that also reads keys.
type keyAuth struct{ m *Module }

// read [Private]: checks the key once per request, false when there is none.
func (a keyAuth) read(c *gin.Context) (result, bool) {
	token, ok := strings.CutPrefix(c.GetHeader("Authorization"), "Bearer ")
	if !ok || !strings.HasPrefix(token, "nzk_") {
		return result{}, false
	}
	if saved, found := c.Get("nz_apikey"); found {
		return saved.(result), true
	}
	user, status := a.m.check(c.Request.Context(), token, c.Request)
	res := result{user, status}
	c.Set("nz_apikey", res)
	return res, true
}

// CurrentUser [Public]: the user of the key or of the login.
func (a keyAuth) CurrentUser(c *gin.Context) (authapi.User, bool) {
	if res, ok := a.read(c); ok {
		return authapi.User{ID: res.user}, res.status == http.StatusOK
	}
	return a.m.config.Auth.CurrentUser(c)
}

// InjectUser [Public]: the middleware of the login.
func (a keyAuth) InjectUser() gin.HandlerFunc { return a.m.config.Auth.InjectUser() }

// RequireAuth [Public]: lets a good key or a login pass.
func (a keyAuth) RequireAuth() gin.HandlerFunc {
	login := a.m.config.Auth.RequireAuth()
	return func(c *gin.Context) {
		res, ok := a.read(c)
		if !ok {
			login(c)
			return
		}
		if res.status != http.StatusOK {
			c.AbortWithStatusJSON(res.status, gin.H{"error": http.StatusText(res.status)})
		}
	}
}

// handleList [Route]: GET /api/keys
func (m *Module) handleList(c *gin.Context) {
	user, ok := m.config.Auth.CurrentUser(c)
	if !ok {
		c.Status(http.StatusUnauthorized)
		return
	}
	keys, err := m.table.Find(c.Request.Context(), "WHERE user_id = ? ORDER BY created_at", user.ID)
	if err != nil {
		m.config.Logger.Error("apikey-api", "error", err)
		c.Status(http.StatusInternalServerError)
		return
	}
	c.JSON(http.StatusOK, keys)
}

// handleAdd [Route]: POST /api/keys
func (m *Module) handleAdd(c *gin.Context) {
	user, ok := m.config.Auth.CurrentUser(c)
	if !ok {
		c.Status(http.StatusUnauthorized)
		return
	}
	var in struct {
		Name   string   `json:"name"`
		Scopes []string `json:"scopes"`
		Days   int      `json:"days"`
	}
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, 64<<10)
	if c.ContentType() != "application/json" || c.ShouldBindJSON(&in) != nil || in.Days < 0 || in.Days > 3650 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "send name, scopes and days as JSON"})
		return
	}
	key, token, err := m.Create(c.Request.Context(), user.ID, in.Name, in.Scopes, time.Duration(in.Days)*24*time.Hour)
	if err != nil {
		m.config.Logger.Warn("apikey-api", "error", err)
		c.JSON(http.StatusBadRequest, gin.H{"error": "key was not made, check name and scopes"})
		return
	}
	c.JSON(http.StatusCreated, gin.H{"key": key, "token": token})
}

// handleDelete [Route]: DELETE /api/keys/:id
func (m *Module) handleDelete(c *gin.Context) {
	user, ok := m.config.Auth.CurrentUser(c)
	if !ok {
		c.Status(http.StatusUnauthorized)
		return
	}
	if err := m.Delete(c.Request.Context(), user.ID, c.Param("id")); err != nil {
		m.config.Logger.Error("apikey-api", "error", err)
		c.Status(http.StatusInternalServerError)
		return
	}
	c.Status(http.StatusNoContent)
}
