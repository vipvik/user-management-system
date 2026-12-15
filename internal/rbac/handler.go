package rbac

import (
	"net/http"

	"github.com/example/multitenant-ums/internal/authn"
	"github.com/example/multitenant-ums/internal/platform/httpx"
)

type Handler struct{ service *Service }

func NewHandler(service *Service) *Handler { return &Handler{service: service} }

func (h *Handler) CreateRole(w http.ResponseWriter, r *http.Request) {
	principal, _ := authn.PrincipalFromContext(r.Context())
	var request CreateRoleRequest
	if err := httpx.DecodeJSON(w, r, &request); err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	role, err := h.service.CreateRole(r.Context(), principal.TenantID, r.PathValue("tenantID"),
		principal.UserID, principal.IP, request)
	if err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	httpx.WriteJSON(w, http.StatusCreated, role)
}

func (h *Handler) GetRole(w http.ResponseWriter, r *http.Request) {
	principal, _ := authn.PrincipalFromContext(r.Context())
	role, err := h.service.GetRole(r.Context(), principal.TenantID, r.PathValue("tenantID"), r.PathValue("roleID"))
	if err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, role)
}

func (h *Handler) ListRoles(w http.ResponseWriter, r *http.Request) {
	principal, _ := authn.PrincipalFromContext(r.Context())
	roles, err := h.service.ListRoles(r.Context(), principal.TenantID, r.PathValue("tenantID"))
	if err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, map[string]any{"data": roles})
}

func (h *Handler) UpdateRole(w http.ResponseWriter, r *http.Request) {
	principal, _ := authn.PrincipalFromContext(r.Context())
	var request UpdateRoleRequest
	if err := httpx.DecodeJSON(w, r, &request); err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	role, err := h.service.UpdateRole(r.Context(), principal.TenantID, r.PathValue("tenantID"),
		r.PathValue("roleID"), principal.UserID, principal.IP, request)
	if err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, role)
}

func (h *Handler) DeleteRole(w http.ResponseWriter, r *http.Request) {
	principal, _ := authn.PrincipalFromContext(r.Context())
	if err := h.service.DeleteRole(r.Context(), principal.TenantID, r.PathValue("tenantID"),
		r.PathValue("roleID"), principal.UserID, principal.IP); err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	httpx.WriteJSON(w, http.StatusNoContent, nil)
}

func (h *Handler) SetPermissions(w http.ResponseWriter, r *http.Request) {
	principal, _ := authn.PrincipalFromContext(r.Context())
	var request SetPermissionsRequest
	if err := httpx.DecodeJSON(w, r, &request); err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	role, err := h.service.SetPermissions(r.Context(), principal.TenantID, r.PathValue("tenantID"),
		r.PathValue("roleID"), principal.UserID, principal.IP, request)
	if err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, role)
}

func (h *Handler) ListPermissions(w http.ResponseWriter, r *http.Request) {
	principal, _ := authn.PrincipalFromContext(r.Context())
	permissions, err := h.service.ListPermissions(r.Context(), principal.TenantID, r.PathValue("tenantID"))
	if err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, map[string]any{"data": permissions})
}

func (h *Handler) AssignRoles(w http.ResponseWriter, r *http.Request) {
	principal, _ := authn.PrincipalFromContext(r.Context())
	var request AssignRolesRequest
	if err := httpx.DecodeJSON(w, r, &request); err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	if err := h.service.AssignRoles(r.Context(), principal.TenantID, r.PathValue("tenantID"),
		r.PathValue("userID"), principal.UserID, principal.IP, request); err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	httpx.WriteJSON(w, http.StatusNoContent, nil)
}
