package user

import (
	"net/http"

	"github.com/example/multitenant-ums/internal/authn"
	"github.com/example/multitenant-ums/internal/platform/httpx"
)

type Handler struct{ service *Service }

func NewHandler(service *Service) *Handler { return &Handler{service: service} }

func (h *Handler) Create(w http.ResponseWriter, r *http.Request) {
	principal, _ := authn.PrincipalFromContext(r.Context())
	var request CreateRequest
	if err := httpx.DecodeJSON(w, r, &request); err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	created, err := h.service.Create(r.Context(), principal.TenantID, r.PathValue("tenantID"),
		principal.UserID, principal.IP, request)
	if err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	httpx.WriteJSON(w, http.StatusCreated, created)
}

func (h *Handler) Get(w http.ResponseWriter, r *http.Request) {
	principal, _ := authn.PrincipalFromContext(r.Context())
	result, err := h.service.Get(r.Context(), principal.TenantID, r.PathValue("tenantID"), r.PathValue("userID"))
	if err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, result)
}

func (h *Handler) List(w http.ResponseWriter, r *http.Request) {
	principal, _ := authn.PrincipalFromContext(r.Context())
	page := httpx.ParsePage(r)
	users, total, err := h.service.List(r.Context(), principal.TenantID, r.PathValue("tenantID"), Filter{
		Query: r.URL.Query().Get("q"), Status: r.URL.Query().Get("status"), Limit: page.Size, Offset: page.Offset,
	})
	if err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, httpx.ListResponse[[]User]{Data: users,
		Meta: httpx.PageMeta{Page: page.Number, PageSize: page.Size, Total: total}})
}

func (h *Handler) Update(w http.ResponseWriter, r *http.Request) {
	principal, _ := authn.PrincipalFromContext(r.Context())
	var request UpdateRequest
	if err := httpx.DecodeJSON(w, r, &request); err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	updated, err := h.service.Update(r.Context(), principal.TenantID, r.PathValue("tenantID"),
		r.PathValue("userID"), principal.UserID, principal.IP, request)
	if err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, updated)
}

func (h *Handler) Delete(w http.ResponseWriter, r *http.Request) {
	principal, _ := authn.PrincipalFromContext(r.Context())
	if err := h.service.Delete(r.Context(), principal.TenantID, r.PathValue("tenantID"),
		r.PathValue("userID"), principal.UserID, principal.IP); err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	httpx.WriteJSON(w, http.StatusNoContent, nil)
}
