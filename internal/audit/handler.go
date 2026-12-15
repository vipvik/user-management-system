package audit

import (
	"net/http"

	"github.com/example/multitenant-ums/internal/platform/httpx"
)

type Handler struct{ service *Service }

func NewHandler(service *Service) *Handler { return &Handler{service: service} }

func (h *Handler) List(w http.ResponseWriter, r *http.Request) {
	page := httpx.ParsePage(r)
	tenantID := r.PathValue("tenantID")
	events, total, err := h.service.List(r.Context(), tenantID, tenantID, Filter{
		Action: r.URL.Query().Get("action"), ActorID: r.URL.Query().Get("actor_id"),
		Limit: page.Size, Offset: page.Offset,
	})
	if err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, httpx.ListResponse[[]Event]{
		Data: events, Meta: httpx.PageMeta{Page: page.Number, PageSize: page.Size, Total: total},
	})
}
