// Demo of apikey-api: go run ./example, then open http://127.0.0.1:8081
package main

import (
	"database/sql"
	_ "embed"
	"log"
	"net/http"

	apikeyapi "github.com/SORNISITH/apikey-api"
	authapi "github.com/SORNISITH/auth-api"
	"github.com/gin-gonic/gin"
	_ "modernc.org/sqlite"
)

//go:embed index.html
var page []byte

// demoAuth [Private]: everyone is the user "demo", never use it in a real app.
type demoAuth struct{}

// CurrentUser [Private]: the demo user.
func (demoAuth) CurrentUser(*gin.Context) (authapi.User, bool) {
	return authapi.User{ID: "demo"}, true
}

// InjectUser [Private]: does nothing.
func (demoAuth) InjectUser() gin.HandlerFunc { return func(*gin.Context) {} }

// RequireAuth [Private]: lets everyone pass.
func (demoAuth) RequireAuth() gin.HandlerFunc { return func(*gin.Context) {} }

// check [Private]: stops the demo on a setup error.
func check(err error) {
	if err != nil {
		log.Fatal(err)
	}
}

func main() {
	db, err := sql.Open("sqlite", ":memory:")
	check(err)
	db.SetMaxOpenConns(1)
	r := gin.Default()
	r.GET("/", func(c *gin.Context) { c.Data(http.StatusOK, "text/html; charset=utf-8", page) })
	keys := apikeyapi.New(apikeyapi.Config{Router: r, Auth: demoAuth{}, DB: db, Scopes: map[string]string{"/api/notes": "notes"}, PerMinute: 5})
	check(keys.Init())
	auth := keys.Authenticator()
	ok := func(c *gin.Context) { c.JSON(http.StatusOK, gin.H{"ok": true}) }
	r.GET("/api/notes", auth.RequireAuth(), ok)
	r.POST("/api/notes", auth.RequireAuth(), ok)
	r.GET("/api/orders", auth.RequireAuth(), ok)
	check(r.Run("127.0.0.1:8081"))
}
