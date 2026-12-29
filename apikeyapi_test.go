package apikeyapi

import (
	"context"
	"database/sql"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	authapi "github.com/SORNISITH/auth-api"
	"github.com/gin-gonic/gin"
	_ "modernc.org/sqlite"
)

type fakeAuth struct{}

func (fakeAuth) CurrentUser(c *gin.Context) (authapi.User, bool) {
	id := c.GetHeader("X-User")
	return authapi.User{ID: id}, id != ""
}

func (fakeAuth) InjectUser() gin.HandlerFunc { return func(*gin.Context) {} }

func (f fakeAuth) RequireAuth() gin.HandlerFunc {
	return func(c *gin.Context) {
		if _, ok := f.CurrentUser(c); !ok {
			c.AbortWithStatus(http.StatusUnauthorized)
		}
	}
}

func call(r *gin.Engine, method, path, body string, headers ...string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	for i := 0; i+1 < len(headers); i += 2 {
		req.Header.Set(headers[i], headers[i+1])
	}
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	return w
}

func open(t *testing.T) *sql.DB {
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	db.SetMaxOpenConns(1)
	t.Cleanup(func() { db.Close() })
	return db
}

func TestKeys(t *testing.T) {
	r := gin.New()
	m := New(Config{Router: r, Auth: fakeAuth{}, DB: open(t), Scopes: map[string]string{"/api/notes": "notes"}, PerMinute: 2})
	if err := m.Init(); err != nil {
		t.Fatal(err)
	}
	notes := r.Group("/api/notes", m.Authenticator().RequireAuth())
	notes.GET("", func(c *gin.Context) {
		user, _ := m.Authenticator().CurrentUser(c)
		c.String(200, user.ID)
	})
	notes.POST("", func(c *gin.Context) {})
	r.GET("/other", m.Authenticator().RequireAuth(), func(c *gin.Context) {})
	_, token, err := m.Create(context.Background(), "ann", "shop", []string{"notes:read"}, 0)
	if err != nil {
		t.Fatal(err)
	}
	bearer := "Bearer " + token
	if w := call(r, "GET", "/api/notes", "", "Authorization", bearer); w.Code != 200 || w.Body.String() != "ann" {
		t.Fatal("read", w.Code)
	}
	for _, x := range [][3]string{{"POST", "/api/notes", bearer}, {"GET", "/other", bearer}, {"GET", "/api/notes", bearer + "x"}, {"GET", "/api/keys", bearer}} {
		if w := call(r, x[0], x[1], "", "Authorization", x[2]); w.Code != 401 && w.Code != 403 {
			t.Fatal("accepted", x[0], x[1], w.Code)
		}
	}
	call(r, "GET", "/api/notes", "", "Authorization", bearer)
	if w := call(r, "GET", "/api/notes", "", "Authorization", bearer); w.Code != 429 {
		t.Fatal("limit", w.Code)
	}
	if w := call(r, "GET", "/other", "", "X-User", "bob"); w.Code != 200 {
		t.Fatal("login", w.Code)
	}
}
