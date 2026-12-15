package tenant

import (
	"net/http"

	"github.com/example/multitenant-ums/internal/authn"
	"github.com/example/multitenant-ums/internal/platform/httpx"
)

type Handler struct{ service *Service }

func NewHandler(service *Service) *Handler { return &Handler{service: service} }

func (h *Handler) Get(w http.ResponseWriter, r *http.Request) {
	principal, _ := authn.PrincipalFromContext(r.Context())
	tenant, err := h.service.Get(r.Context(), principal.TenantID, r.PathValue("tenantID"))
	if err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, tenant)
}

func (h *Handler) ListCurrent(w http.ResponseWriter, r *http.Request) {
	principal, _ := authn.PrincipalFromContext(r.Context())
	current, err := h.service.Get(r.Context(), principal.TenantID, principal.TenantID)
	if err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, map[string]any{"data": []Tenant{current}})
}

func (h *Handler) Update(w http.ResponseWriter, r *http.Request) {
	principal, _ := authn.PrincipalFromContext(r.Context())
	var request UpdateRequest
	if err := httpx.DecodeJSON(w, r, &request); err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	tenant, err := h.service.Update(r.Context(), principal.TenantID, r.PathValue("tenantID"),
		principal.UserID, principal.IP, request)
	if err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, tenant)
}
