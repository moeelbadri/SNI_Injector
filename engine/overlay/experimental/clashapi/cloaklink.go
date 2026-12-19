package clashapi

import (
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/render"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/route/rule"
)

func mountCloakLinkPolicy(r chi.Router, server *Server, options option.ClashAPIOptions) {
	host, _, err := net.SplitHostPort(options.ExternalController)
	ip := net.ParseIP(host)
	// Never add a privileged write endpoint to an unauthenticated/public controller.
	if err != nil || ip == nil || !ip.IsLoopback() || len(options.Secret) < 32 {
		return
	}
	route := func(w http.ResponseWriter, request *http.Request) {
		remote, _, err := net.SplitHostPort(request.RemoteAddr)
		peer := net.ParseIP(remote)
		// Header-only auth: the stock websocket query-token exception is not accepted.
		if err != nil || peer == nil || !peer.IsLoopback() || request.Header.Get("Authorization") != "Bearer "+options.Secret {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		if request.Header.Get("Origin") != "" {
			http.Error(w, "browser origin not allowed", http.StatusForbidden)
			return
		}
		set, ok := server.router.RuleSet(rule.CloakLinkPolicyTag)
		if !ok {
			http.Error(w, "cloaklink policy not configured", http.StatusNotFound)
			return
		}
		policy, ok := set.(*rule.CloakLinkPolicy)
		if !ok {
			http.Error(w, "cloaklink rule-set has wrong type", http.StatusConflict)
			return
		}
		if request.Method == http.MethodGet {
			render.JSON(w, request, policy.State())
			return
		}
		if strings.Split(request.Header.Get("Content-Type"), ";")[0] != "application/json" {
			http.Error(w, "application/json required", http.StatusUnsupportedMediaType)
			return
		}
		request.Body = http.MaxBytesReader(w, request.Body, 1024*1024)
		decoder := json.NewDecoder(request.Body)
		decoder.DisallowUnknownFields()
		var input rule.CloakLinkUpdate
		if err := decoder.Decode(&input); err != nil {
			http.Error(w, "invalid policy JSON: "+err.Error(), http.StatusBadRequest)
			return
		}
		var extra any
		if err := decoder.Decode(&extra); err != io.EOF {
			http.Error(w, "one JSON document required", http.StatusBadRequest)
			return
		}
		state, err := policy.Apply(input)
		if err != nil {
			if errors.Is(err, rule.ErrCloakLinkRevision) {
				render.Status(request, http.StatusConflict)
				render.JSON(w, request, map[string]any{"error": err.Error(), "active": state})
			} else {
				http.Error(w, err.Error(), http.StatusBadRequest)
			}
			return
		}
		render.JSON(w, request, state)
	}
	r.Get("/cloaklink/policy", route)
	r.Put("/cloaklink/policy", route)
}
