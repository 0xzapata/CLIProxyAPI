package gateway

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
)

// AdminBasePath is where the JSON admin API is mounted.
const AdminBasePath = "/gateway/admin"

const maxAdminBody = 64 << 10

// adminAuth authenticates a management key for the admin API.
func (g *Gateway) adminAuth() gin.HandlerFunc {
	return func(c *gin.Context) {
		c.Header("Cache-Control", "no-store")
		token := bearer(c.GetHeader("Authorization"))
		if token == "" {
			token = strings.TrimSpace(c.GetHeader("X-Api-Key"))
		}
		now := time.Now()
		ip := clientAddr(c)
		if blocked, wait := g.throttle.blocked(ip, now); blocked {
			c.Header("Retry-After", retryAfterSeconds(wait))
			adminError(c, http.StatusTooManyRequests, "too_many_failed_auth", "too many failed authentication attempts; try again later")
			return
		}
		key, err := g.store.Authenticate(token)
		if err != nil {
			if token != "" {
				g.throttle.fail(ip, now)
			}
			adminError(c, http.StatusUnauthorized, "invalid_api_key", "a valid gateway management key is required")
			return
		}
		if !key.AllowsIP(ip) {
			adminError(c, http.StatusForbidden, "ip_not_allowed", "this API key cannot be used from this address")
			return
		}
		if !key.IsManager() {
			adminError(c, http.StatusForbidden, "not_a_management_key", "this key has no management scopes")
			return
		}
		c.Set("gatewayCaller", key)
		c.Next()
	}
}

func adminCaller(c *gin.Context) *Key {
	v, _ := c.Get("gatewayCaller")
	k, _ := v.(*Key)
	return k
}

func adminError(c *gin.Context, status int, code, msg string) {
	c.AbortWithStatusJSON(status, gin.H{"error": gin.H{"code": code, "message": msg}})
}

// respond writes v, or maps err to a status code.
func (g *Gateway) respond(c *gin.Context, action string, status int, v any, err error) {
	if err == nil {
		c.JSON(status, v)
		return
	}
	var ie *InputError
	switch {
	case errors.Is(err, ErrForbidden):
		g.audit(adminCaller(c), action, c.Param("id"), err)
		adminError(c, http.StatusForbidden, "forbidden", err.Error())
	case errors.Is(err, ErrNotFound):
		adminError(c, http.StatusNotFound, "not_found", "not found")
	case errors.Is(err, ErrConfirmRequired):
		adminError(c, http.StatusPreconditionRequired, "confirm_required", err.Error())
	case errors.As(err, &ie):
		adminError(c, http.StatusBadRequest, "invalid_request", ie.Msg)
	default:
		adminError(c, http.StatusInternalServerError, "internal_error", "internal error")
	}
}

func bindJSON(c *gin.Context, dst any) error {
	body, err := io.ReadAll(io.LimitReader(c.Request.Body, maxAdminBody+1))
	if err != nil {
		return &InputError{Msg: "could not read body"}
	}
	if len(body) > maxAdminBody {
		return &InputError{Msg: "body too large"}
	}
	if len(strings.TrimSpace(string(body))) == 0 {
		return nil
	}
	dec := json.NewDecoder(strings.NewReader(string(body)))
	dec.DisallowUnknownFields()
	if err = dec.Decode(dst); err != nil {
		return &InputError{Msg: "invalid JSON: " + err.Error()}
	}
	return nil
}

type confirmBody struct {
	Confirm bool `json:"confirm"`
}

func (g *Gateway) registerAdminRoutes(e *gin.Engine) {
	r := e.Group(AdminBasePath, g.adminAuth())
	a := g.admin

	r.GET("/status", func(c *gin.Context) {
		v, err := a.Status(adminCaller(c))
		g.respond(c, "status", http.StatusOK, v, err)
	})
	r.GET("/keys", func(c *gin.Context) {
		v, err := a.ListKeys(adminCaller(c))
		g.respond(c, "keys.list", http.StatusOK, gin.H{"keys": v}, err)
	})
	r.POST("/keys", func(c *gin.Context) {
		var req KeyRequest
		if err := bindJSON(c, &req); err != nil {
			g.respond(c, "keys.create", 0, nil, err)
			return
		}
		v, err := a.CreateKey(adminCaller(c), req)
		g.respond(c, "keys.create", http.StatusCreated, v, err)
	})
	r.GET("/keys/:id", func(c *gin.Context) {
		v, err := a.GetKey(adminCaller(c), c.Param("id"))
		g.respond(c, "keys.get", http.StatusOK, v, err)
	})
	r.PATCH("/keys/:id", func(c *gin.Context) {
		var req KeyRequest
		if err := bindJSON(c, &req); err != nil {
			g.respond(c, "keys.update", 0, nil, err)
			return
		}
		v, err := a.UpdateKey(adminCaller(c), c.Param("id"), req)
		g.respond(c, "keys.update", http.StatusOK, v, err)
	})
	r.POST("/keys/:id/rotate", func(c *gin.Context) {
		v, err := a.RotateKey(adminCaller(c), c.Param("id"))
		g.respond(c, "keys.rotate", http.StatusOK, v, err)
	})
	r.POST("/keys/:id/revoke", func(c *gin.Context) {
		var body confirmBody
		if err := bindJSON(c, &body); err != nil {
			g.respond(c, "keys.revoke", 0, nil, err)
			return
		}
		v, err := a.RevokeKey(adminCaller(c), c.Param("id"), body.Confirm)
		g.respond(c, "keys.revoke", http.StatusOK, v, err)
	})
	r.GET("/usage", func(c *gin.Context) {
		days, _ := strconv.Atoi(c.Query("days"))
		v, err := a.Usage(adminCaller(c), c.Query("key"), days)
		g.respond(c, "usage", http.StatusOK, v, err)
	})
	r.GET("/ledger", func(c *gin.Context) {
		limit, _ := strconv.Atoi(c.Query("limit"))
		v, err := a.Ledger(adminCaller(c), c.Query("key"), limit)
		g.respond(c, "ledger", http.StatusOK, gin.H{"entries": v}, err)
	})
	r.GET("/prices", func(c *gin.Context) {
		v, err := a.ListPrices(adminCaller(c))
		g.respond(c, "pricing.list", http.StatusOK, gin.H{"prices": v}, err)
	})
	r.PUT("/prices", func(c *gin.Context) {
		var in PriceInput
		if err := bindJSON(c, &in); err != nil {
			g.respond(c, "pricing.set", 0, nil, err)
			return
		}
		v, err := a.SetPrice(adminCaller(c), in)
		g.respond(c, "pricing.set", http.StatusOK, v, err)
	})
	r.GET("/combos", func(c *gin.Context) {
		v, err := a.ListCombos(adminCaller(c))
		g.respond(c, "combos.list", http.StatusOK, gin.H{"combos": v}, err)
	})
	r.GET("/combos/:name", func(c *gin.Context) {
		v, err := a.GetCombo(adminCaller(c), c.Param("name"))
		g.respond(c, "combos.get", http.StatusOK, v, err)
	})
	r.PUT("/combos/:name", func(c *gin.Context) {
		var in Combo
		if err := bindJSON(c, &in); err != nil {
			g.respond(c, "combos.save", 0, nil, err)
			return
		}
		if in.Name != "" && !strings.EqualFold(in.Name, c.Param("name")) {
			g.respond(c, "combos.save", 0, nil, &InputError{Msg: "the name in the body does not match the URL"})
			return
		}
		in.Name = c.Param("name")
		in.UpdatedAt, in.UpdatedBy = time.Time{}, ""
		v, err := a.SaveCombo(adminCaller(c), in)
		g.respond(c, "combos.save", http.StatusOK, v, err)
	})
	r.DELETE("/combos/:name", func(c *gin.Context) {
		err := a.DeleteCombo(adminCaller(c), c.Param("name"), c.Query("confirm") == "true")
		g.respond(c, "combos.delete", http.StatusOK, gin.H{"deleted": c.Param("name")}, err)
	})
	r.GET("/combos/:name/resolve", func(c *gin.Context) {
		v, err := a.ResolveCombo(adminCaller(c), c.Param("name"), c.Query("key"))
		g.respond(c, "combos.resolve", http.StatusOK, v, err)
	})
	r.DELETE("/prices", func(c *gin.Context) {
		err := a.DeletePrice(adminCaller(c), c.Query("model"), c.Query("confirm") == "true")
		g.respond(c, "pricing.delete", http.StatusOK, gin.H{"deleted": c.Query("model")}, err)
	})
	r.GET("/audit", func(c *gin.Context) {
		caller := adminCaller(c)
		if err := require(caller, ScopeAdmin); err != nil {
			g.respond(c, "audit", 0, nil, err)
			return
		}
		limit, _ := strconv.Atoi(c.Query("limit"))
		v, err := g.RecentAudit(limit)
		g.respond(c, "audit", http.StatusOK, gin.H{"entries": v}, err)
	})
}
